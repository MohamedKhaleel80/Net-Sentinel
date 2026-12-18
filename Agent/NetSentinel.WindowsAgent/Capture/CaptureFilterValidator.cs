namespace NetSentinel.WindowsAgent.Capture;

/// <summary>
/// Validates operator-provided BPF expressions before they are compiled by
/// Npcap. Quoting and shell metacharacters are rejected because the Agent never
/// invokes a shell and because a malformed expression must not be able to alter
/// process behavior.
/// </summary>
public static class CaptureFilterValidator
{
    public static bool IsValid(string? filter)
    {
        if (string.IsNullOrWhiteSpace(filter))
        {
            return true;
        }

        if (filter.Length > 256)
        {
            return false;
        }

        return !filter.Any(character =>
            char.IsControl(character) ||
            character is '"' or '\'' or '`' or ';' or '|' or
                '&' or '<' or '>' or '$');
    }
}
