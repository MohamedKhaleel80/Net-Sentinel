namespace NetSentinel.API.Services;

/// <summary>
/// Registration input was rejected before or by Identity. Carries field-level
/// validation messages so the API can return a structured 400 response.
/// </summary>
public sealed class AuthValidationException : Exception
{
    public AuthValidationException(
        IReadOnlyDictionary<string, string[]> errors)
        : base("One or more registration fields are invalid.")
    {
        Errors = errors;
    }

    public IReadOnlyDictionary<string, string[]> Errors { get; }
}

/// <summary>
/// Registration conflicts with an existing account. The message intentionally
/// does not confirm whether a specific email address is registered.
/// </summary>
public sealed class AuthConflictException : Exception
{
    public AuthConflictException()
        : base("An account could not be created with those details.")
    {
    }
}
