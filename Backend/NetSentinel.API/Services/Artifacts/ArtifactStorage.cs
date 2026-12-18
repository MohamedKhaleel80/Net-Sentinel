using System.Globalization;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NetSentinel.API.Models.Settings;

namespace NetSentinel.API.Services.Artifacts;

public enum CaptureFileFormat
{
    Unknown,
    Pcap,
    PcapNg
}

public sealed record CaptureFileSignature(
    CaptureFileFormat Format,
    string Extension,
    bool IsValid,
    string? Error);

public static class CaptureFileValidator
{
    public static CaptureFileSignature Inspect(
        ReadOnlySpan<byte> header,
        string? fileNameExtension = null)
    {
        if (header.Length < 4)
        {
            return new CaptureFileSignature(
                CaptureFileFormat.Unknown,
                string.Empty,
                false,
                "The file is too small to be a capture file.");
        }

        CaptureFileFormat format;
        string extension;

        if (header.Length >= 12 &&
            header[0] == 0x0A &&
            header[1] == 0x0D &&
            header[2] == 0x0D &&
            header[3] == 0x0A)
        {
            var byteOrderMagic = ReadUInt32(header.Slice(8, 4), bigEndian: false);

            if (byteOrderMagic == 0x1A2B3C4D)
            {
                // Little-endian section header.
                if (!TryValidatePcapNgBlock(header, bigEndian: false, out var error))
                {
                    return new CaptureFileSignature(
                        CaptureFileFormat.PcapNg,
                        ".pcapng",
                        false,
                        error);
                }
            }
            else if (byteOrderMagic == 0x4D3C2B1A)
            {
                if (!TryValidatePcapNgBlock(header, bigEndian: true, out var error))
                {
                    return new CaptureFileSignature(
                        CaptureFileFormat.PcapNg,
                        ".pcapng",
                        false,
                        error);
                }
            }
            else
            {
                return new CaptureFileSignature(
                    CaptureFileFormat.PcapNg,
                    ".pcapng",
                    false,
                    "The PCAPNG section header does not contain a valid byte-order magic value.");
            }

            format = CaptureFileFormat.PcapNg;
            extension = ".pcapng";
        }
        else if (header.Length >= 24 &&
                 IsPcapMagic(header[..4], out var bigEndian))
        {
            var major = ReadUInt16(header.Slice(4, 2), bigEndian);

            if (major != 2)
            {
                return new CaptureFileSignature(
                    CaptureFileFormat.Pcap,
                    ".pcap",
                    false,
                    $"Unsupported PCAP version {major}.");
            }

            var snapLength = ReadUInt32(header.Slice(16, 4), bigEndian);

            if (snapLength == 0 || snapLength > 16 * 1024 * 1024)
            {
                return new CaptureFileSignature(
                    CaptureFileFormat.Pcap,
                    ".pcap",
                    false,
                    "The PCAP snapshot length is not plausible.");
            }

            format = CaptureFileFormat.Pcap;
            extension = ".pcap";
        }
        else
        {
            return new CaptureFileSignature(
                CaptureFileFormat.Unknown,
                string.Empty,
                false,
                "The file signature is not a supported PCAP or PCAPNG header.");
        }

        if (!string.IsNullOrWhiteSpace(fileNameExtension))
        {
            var supplied = fileNameExtension.Trim().ToLowerInvariant();

            if (supplied is not ".pcap" and not ".pcapng")
            {
                return new CaptureFileSignature(
                    format,
                    extension,
                    false,
                    "Only .pcap and .pcapng files are supported.");
            }

            if (!string.Equals(supplied, extension, StringComparison.Ordinal))
            {
                return new CaptureFileSignature(
                    format,
                    extension,
                    false,
                    $"The file name extension {supplied} does not match the detected {extension} format.");
            }
        }

        return new CaptureFileSignature(format, extension, true, null);
    }

    private static bool IsPcapMagic(
        ReadOnlySpan<byte> magic,
        out bool bigEndian)
    {
        bigEndian = false;

        // Little-endian microsecond/nanosecond and big-endian variants.
        if (magic[0] == 0xD4 && magic[1] == 0xC3 && magic[2] == 0xB2 && magic[3] == 0xA1)
        {
            return true;
        }

        if (magic[0] == 0x4D && magic[1] == 0x3C && magic[2] == 0xB2 && magic[3] == 0xA1)
        {
            return true;
        }

        if (magic[0] == 0xA1 && magic[1] == 0xB2 && magic[2] == 0xC3 && magic[3] == 0xD4)
        {
            bigEndian = true;
            return true;
        }

        if (magic[0] == 0xA1 && magic[1] == 0xB2 && magic[2] == 0x3C && magic[3] == 0x4D)
        {
            bigEndian = true;
            return true;
        }

        return false;
    }

    private static bool TryValidatePcapNgBlock(
        ReadOnlySpan<byte> header,
        bool bigEndian,
        out string? error)
    {
        error = null;

        if (header.Length < 12)
        {
            error = "The PCAPNG section header is truncated.";
            return false;
        }

        var blockLength = ReadUInt32(header.Slice(4, 4), bigEndian);

        if (blockLength < 28 || blockLength > 64 * 1024 * 1024 || blockLength % 4 != 0)
        {
            error = "The PCAPNG section header length is not plausible.";
            return false;
        }

        return true;
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> data, bool bigEndian) =>
        bigEndian
            ? (ushort)((data[0] << 8) | data[1])
            : (ushort)(data[0] | (data[1] << 8));

    private static uint ReadUInt32(ReadOnlySpan<byte> data, bool bigEndian) =>
        bigEndian
            ? ((uint)data[0] << 24) |
              ((uint)data[1] << 16) |
              ((uint)data[2] << 8) |
              data[3]
            : data[0] |
              ((uint)data[1] << 8) |
              ((uint)data[2] << 16) |
              ((uint)data[3] << 24);
}

public sealed record StoredArtifactFile(
    string OriginalFileName,
    string StoredFileName,
    string RelativePath,
    string Sha256,
    long SizeBytes,
    CaptureFileFormat Format);

/// <summary>
/// Owns all filesystem access for captured and uploaded artifacts. User input
/// is never used as a path; files receive generated names under the configured
/// root. Deletion and read access re-validate containment under the root.
/// </summary>
public sealed class ArtifactStorage
{
    private readonly ArtifactStorageOptions _options;
    private readonly ILogger<ArtifactStorage> _logger;
    private readonly string _root;

    public ArtifactStorage(
        IOptions<ArtifactStorageOptions> options,
        IWebHostEnvironment environment,
        ILogger<ArtifactStorage> logger)
    {
        _options = options.Value;
        _logger = logger;

        var configured = Environment.ExpandEnvironmentVariables(
            (_options.RootPath ?? string.Empty).Trim());

        if (string.IsNullOrWhiteSpace(configured))
        {
            configured = Path.Combine(
                environment.ContentRootPath,
                "Data",
                "Artifacts");
        }

        if (!Path.IsPathRooted(configured))
        {
            configured = Path.Combine(environment.ContentRootPath, configured);
        }

        _root = Path.GetFullPath(configured);
        Directory.CreateDirectory(_root);
        Directory.CreateDirectory(Path.Combine(_root, "temp"));
        Directory.CreateDirectory(Path.Combine(_root, "users"));
    }

    public string RootPath => _root;

    public async Task<StoredArtifactFile> SaveAsync(
        Stream source,
        int ownerUserId,
        string? originalFileName,
        string? declaredExtension,
        long maxBytes,
        CancellationToken cancellationToken,
        string? expectedSha256 = null)
    {
        if (maxBytes <= 0)
        {
            throw new InvalidOperationException(
                "A positive storage limit is required.");
        }

        var safeOriginal = SanitizeDisplayName(originalFileName);
        var expectedExtension = Path.GetExtension(safeOriginal)
            .ToLowerInvariant();

        if (!string.IsNullOrWhiteSpace(declaredExtension))
        {
            expectedExtension = declaredExtension.StartsWith('.')
                ? declaredExtension.ToLowerInvariant()
                : "." + declaredExtension.ToLowerInvariant();
        }

        if (expectedExtension is not ".pcap" and not ".pcapng")
        {
            throw new ArtifactValidationException(
                "Only .pcap and .pcapng files are supported.");
        }

        var tempPath = Path.Combine(
            _root,
            "temp",
            Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture) + ".upload");

        CaptureFileSignature signature = new(
            CaptureFileFormat.Unknown,
            string.Empty,
            false,
            "The file could not be read.");

        long totalBytes = 0;
        byte[]? header = null;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        try
        {
            await using (var destination = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                var buffer = new byte[64 * 1024];
                var firstRead = true;

                while (true)
                {
                    var read = await source.ReadAsync(
                        buffer.AsMemory(0, buffer.Length),
                        cancellationToken);

                    if (read <= 0)
                    {
                        break;
                    }

                    totalBytes += read;

                    if (totalBytes > maxBytes)
                    {
                        throw new ArtifactValidationException(
                            $"The file exceeds the configured limit of {maxBytes} bytes.");
                    }

                    if (firstRead)
                    {
                        var headerLength = Math.Min(read, 64);
                        header = buffer.AsSpan(0, headerLength).ToArray();
                        signature = CaptureFileValidator.Inspect(
                            header,
                            expectedExtension);
                        firstRead = false;
                    }

                    hash.AppendData(buffer, 0, read);
                    await destination.WriteAsync(
                        buffer.AsMemory(0, read),
                        cancellationToken);
                }

                await destination.FlushAsync(cancellationToken);
            }

            if (header == null)
            {
                throw new ArtifactValidationException(
                    "The uploaded file is empty.");
            }

            if (!signature.IsValid)
            {
                throw new ArtifactValidationException(
                    signature.Error ?? "The capture file is not valid.");
            }

            var sha256 = Convert.ToHexString(hash.GetHashAndReset())
                .ToLowerInvariant();

            if (!string.IsNullOrWhiteSpace(expectedSha256) &&
                !string.Equals(
                    sha256,
                    expectedSha256.Trim(),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new ArtifactValidationException(
                    "The uploaded capture hash does not match the hash reported by the Agent.");
            }

            var ownerDirectory = Path.Combine(
                _root,
                "users",
                ownerUserId.ToString(CultureInfo.InvariantCulture),
                "artifacts");

            Directory.CreateDirectory(ownerDirectory);

            var storedName =
                Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture) +
                signature.Extension;

            var finalPath = Path.Combine(ownerDirectory, storedName);

            File.Move(tempPath, finalPath);

            var relativePath = Path.GetRelativePath(_root, finalPath);

            _logger.LogInformation(
                "Stored capture artifact {StoredName} ({SizeBytes} bytes, SHA-256 {Sha256}) for user {UserId}.",
                storedName,
                totalBytes,
                sha256,
                ownerUserId);

            return new StoredArtifactFile(
                safeOriginal,
                storedName,
                relativePath,
                sha256,
                totalBytes,
                signature.Format);
        }
        catch
        {
            TryDelete(tempPath);
            throw;
        }
    }

    public string ResolvePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new ArtifactValidationException(
                "The artifact does not have a stored file.");
        }

        var combined = Path.GetFullPath(Path.Combine(_root, relativePath));
        var relative = Path.GetRelativePath(_root, combined);

        if (Path.IsPathRooted(relative) ||
            relative == ".." ||
            relative.StartsWith(
                ".." + Path.DirectorySeparatorChar,
                StringComparison.Ordinal) ||
            relative.StartsWith(
                ".." + Path.AltDirectorySeparatorChar,
                StringComparison.Ordinal))
        {
            throw new ArtifactValidationException(
                "The artifact path is outside the configured storage root.");
        }

        return combined;
    }

    public void DeleteFile(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return;
        }

        try
        {
            var path = ResolvePath(relativePath);

            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Artifact file deletion failed for a stored relative path.");
        }
    }

    public async Task<byte[]?> ReadHeaderAsync(
        string relativePath,
        CancellationToken cancellationToken)
    {
        var path = ResolvePath(relativePath);

        if (!File.Exists(path))
        {
            return null;
        }

        var buffer = new byte[64];
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        var read = await stream.ReadAsync(buffer, cancellationToken);
        return read <= 0 ? null : buffer.AsSpan(0, read).ToArray();
    }

    private static string SanitizeDisplayName(string? name)
    {
        var candidate = Path.GetFileName(name ?? string.Empty).Trim();

        if (string.IsNullOrWhiteSpace(candidate))
        {
            return "capture";
        }

        candidate = new string(
            candidate
                .Where(character =>
                    !char.IsControl(character) &&
                    character is not '<' and not '>' and not ':' and
                    not '"' and not '/' and not '\\' and not '|' and
                    not '?' and not '*')
                .ToArray());

        if (candidate.Length > 200)
        {
            var extension = Path.GetExtension(candidate);
            candidate = candidate[..(200 - extension.Length)] + extension;
        }

        return string.IsNullOrWhiteSpace(candidate) ? "capture" : candidate;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best effort cleanup of an invalid upload.
        }
    }
}

public sealed class ArtifactValidationException : Exception
{
    public ArtifactValidationException(string message)
        : base(message)
    {
    }
}
