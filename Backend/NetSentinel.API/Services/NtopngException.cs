namespace NetSentinel.Ntopng.Services;

public enum NtopngErrorKind { Unreachable, Timeout, AuthenticationFailed, UpstreamError, InvalidResponse }

/// <summary>Sanitized error: Message never contains credentials, headers, or raw upstream bodies.</summary>
public sealed class NtopngException : Exception
{
    public NtopngErrorKind Kind { get; }
    public NtopngException(NtopngErrorKind kind, string message, Exception? inner = null) : base(message, inner) => Kind = kind;
}
