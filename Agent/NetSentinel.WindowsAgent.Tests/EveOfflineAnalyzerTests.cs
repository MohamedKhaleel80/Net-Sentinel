using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using NetSentinel.WindowsAgent.Analysis;

namespace NetSentinel.WindowsAgent.Tests;

public sealed class EveOfflineAnalyzerTests
{
    private static readonly string SourceSha256 =
        Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes("capture")))
            .ToLowerInvariant();

    [Fact]
    public void Analyze_projects_eve_events_onto_the_bounded_contract()
    {
        using var temp = new TempDirectory();
        var evePath = temp.File("eve.json");

        var lines = new[]
        {
            """
            {"timestamp":"2026-12-10T02:00:00.000000+0000","event_type":"alert","src_ip":"10.0.0.10","src_port":12345,"dest_ip":"10.0.0.20","dest_port":53,"proto":"UDP","payload":"SECRET-PAYLOAD","alert":{"signature":"NetSentinel validation DNS query","signature_id":9000002,"severity":1,"category":"NetSentinel","action":"allowed"}}
            """,
            """
            {"timestamp":"2026-12-10T02:00:01.000000+0000","event_type":"dns","src_ip":"10.0.0.10","dest_ip":"10.0.0.20","dns":{"queries":[{"rrname":"netsentinel-test.invalid","rrtype":"A"},{"rrname":"second.example.test","rrtype":"AAAA"},{"rrname":"netsentinel-test.invalid","rrtype":"AAAA"}]}}
            """,
            """
            {"timestamp":"2026-12-10T02:00:01.500000+0000","event_type":"dns","src_ip":"10.0.0.10","dest_ip":"10.0.0.20","dns":{"queries":[{"rrname":"netsentinel-test.invalid","rrtype":"A"}]}}
            """,
            """
            {"timestamp":"2026-12-10T02:00:02.000000+0000","event_type":"http","http":{"hostname":"example.test"}}
            """,
            """
            {"timestamp":"2026-12-10T02:00:03.000000+0000","event_type":"tls","tls":{"sni":"tls.example.test"}}
            """,
            """
            {"timestamp":"2026-12-10T02:00:04.000000+0000","event_type":"flow","src_ip":"10.0.0.10","dest_ip":"10.0.0.20","flow":{"bytes_toserver":84,"bytes_toclient":100,"pkts_toserver":1,"pkts_toclient":2}}
            """,
            "this line is not json",
            """
            {"timestamp":"2026-12-10T02:00:06.000000+0000","event_type":"stats","stats":{"decoder":{"pkts":2,"bytes":193}}}
            """
        };

        File.WriteAllLines(evePath, lines);

        var analyzer = new EveOfflineAnalyzer(
            NullLogger<EveOfflineAnalyzer>.Instance);

        var result = analyzer.Analyze(
            evePath,
            "capture.pcap",
            193,
            SourceSha256,
            "8.0.8",
            new EveAnalysisOptions());

        Assert.Equal("suricata", result.Engine);
        Assert.Equal("8.0.8", result.EngineVersion);
        Assert.Equal("capture.pcap", result.SourceFile!.Name);
        Assert.Equal(193, result.SourceFile.SizeBytes);
        Assert.Equal(SourceSha256, result.SourceFile.Sha256);

        Assert.NotNull(result.Summary);
        Assert.Equal(1, result.Summary!.FlowCount);
        Assert.Equal(2, result.Summary.DnsCount);
        Assert.Equal(1, result.Summary.HttpCount);
        Assert.Equal(1, result.Summary.TlsCount);
        Assert.Equal(1, result.Summary.AlertCount);
        Assert.Equal(1, result.Summary.UniqueSourceIpCount);
        Assert.Equal(1, result.Summary.UniqueDestinationIpCount);

        var finding = Assert.Single(result.Findings);
        Assert.Equal("NetSentinel validation DNS query", finding.Signature);
        Assert.Equal(9000002, finding.SignatureId);
        Assert.Equal(1, finding.Severity);
        Assert.Equal("UDP", finding.Protocol);
        Assert.Equal("10.0.0.10", finding.SourceIp);
        Assert.Equal(53, finding.DestinationPort);

        Assert.Contains(
            result.DnsQueries,
            item => item.Name == "netsentinel-test.invalid" && item.Count == 2);
        Assert.Contains(
            result.DnsQueries,
            item => item.Name == "second.example.test" && item.Count == 1);
        Assert.DoesNotContain(
            result.DnsQueries,
            item => item.Name == "netsentinel-test.invalid" && item.Count == 3);
        Assert.Contains(
            result.HttpHosts,
            item => item.Name == "example.test" && item.Count == 1);
        Assert.Contains(
            result.TlsServerNames,
            item => item.Name == "tls.example.test" && item.Count == 1);

        Assert.Equal(2, result.TopTalkers.Count);
        Assert.Equal("destination", result.TopTalkers[0].Direction);
        Assert.Equal(100, result.TopTalkers[0].Bytes);
        Assert.Equal("source", result.TopTalkers[1].Direction);
        Assert.Equal(84, result.TopTalkers[1].Bytes);

        Assert.NotNull(result.Capture);
        Assert.Equal(2, result.Capture!.PacketsAnalyzed);
        Assert.Equal(193, result.Capture.BytesAnalyzed);
        Assert.Equal(6, result.Capture.DurationSeconds!.Value, 3);

        var json = JsonSerializer.Serialize(
            result,
            new JsonSerializerOptions(JsonSerializerDefaults.Web));

        Assert.DoesNotContain("SECRET-PAYLOAD", json);
        Assert.DoesNotContain("payload", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("netsentinel-test.invalid", json);
    }

    [Fact]
    public void Analyze_reads_legacy_dns_shapes_and_ignores_missing_names()
    {
        using var temp = new TempDirectory();
        var evePath = temp.File("eve.json");

        var lines = new[]
        {
            """
            {"timestamp":"2026-12-10T03:00:00.000000+0000","event_type":"dns","dns":{"rrname":"legacy.example.test","rrtype":"A"}}
            """,
            """
            {"timestamp":"2026-12-10T03:00:01.000000+0000","event_type":"dns","dns":{"query":[{"rrname":"legacy.example.test"},{"rrname":"second.legacy.test"},{"rrname":"second.legacy.test"}]}}
            """,
            """
            {"timestamp":"2026-12-10T03:00:02.000000+0000","event_type":"dns","dns":{"queries":[{"rrtype":"A"},{"rrname":"modern.example.test"}]}}
            """,
            """
            {"timestamp":"2026-12-10T03:00:03.000000+0000","event_type":"dns"}
            """
        };

        File.WriteAllLines(evePath, lines);

        var analyzer = new EveOfflineAnalyzer(
            NullLogger<EveOfflineAnalyzer>.Instance);

        var result = analyzer.Analyze(
            evePath,
            "legacy.pcap",
            1,
            SourceSha256,
            "8.0.8",
            new EveAnalysisOptions());

        Assert.Equal(4, result.Summary!.DnsCount);
        Assert.Equal(3, result.DnsQueries.Count);
        Assert.Equal(
            2,
            result.DnsQueries
                .Single(item => item.Name == "legacy.example.test")
                .Count);
        Assert.Equal(
            1,
            result.DnsQueries
                .Single(item => item.Name == "second.legacy.test")
                .Count);
        Assert.Equal(
            1,
            result.DnsQueries
                .Single(item => item.Name == "modern.example.test")
                .Count);
        Assert.DoesNotContain(
            result.DnsQueries,
            item => string.IsNullOrWhiteSpace(item.Name));
    }

    [Fact]
    public void Analyze_returns_a_note_when_suricata_wrote_no_eve_log()
    {
        using var temp = new TempDirectory();

        var analyzer = new EveOfflineAnalyzer(
            NullLogger<EveOfflineAnalyzer>.Instance);

        var result = analyzer.Analyze(
            temp.File("missing-eve.json"),
            "capture.pcap",
            0,
            SourceSha256,
            null,
            new EveAnalysisOptions());

        Assert.Empty(result.Findings);
        Assert.Equal(0, result.Summary!.FlowCount);
        Assert.Contains(
            result.Notes,
            note => note.Contains("did not produce", StringComparison.Ordinal));
    }

    [Fact]
    public void Analyze_bounds_findings_and_notes_truncation()
    {
        using var temp = new TempDirectory();
        var evePath = temp.File("eve.json");

        var lines = Enumerable
            .Range(0, 5)
            .Select(index =>
                JsonSerializer.Serialize(new
                {
                    timestamp =
                        $"2026-12-10T02:00:0{index}.000000+0000",
                    event_type = "alert",
                    src_ip = "10.0.0.10",
                    dest_ip = "10.0.0.20",
                    proto = "UDP",
                    alert = new
                    {
                        signature = $"Alert {index}",
                        signature_id = 9000000 + index,
                        severity = 2,
                        category = "Test",
                        action = "allowed"
                    }
                }))
            .ToArray();

        File.WriteAllLines(evePath, lines);

        var analyzer = new EveOfflineAnalyzer(
            NullLogger<EveOfflineAnalyzer>.Instance);

        var result = analyzer.Analyze(
            evePath,
            "capture.pcap",
            1,
            SourceSha256,
            null,
            new EveAnalysisOptions { MaxFindings = 2 });

        Assert.Equal(2, result.Findings.Count);
        Assert.Equal(5, result.Summary!.AlertCount);
        Assert.Contains(
            result.Notes,
            note => note.Contains("Only the first 2", StringComparison.Ordinal));
    }
}
