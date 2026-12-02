namespace KovertShield.Core.Security;

/// <summary>
/// Whose user account the current work is for. Inside the Kovert Service (SYSTEM) a scan or fix requested from the app
/// runs with <see cref="Use"/> set to that user's profile, so every "current user" location in the code —
/// <see cref="KnownLocations"/> folders and HKCU registry paths — points at that user instead of at SYSTEM's own
/// profile. It flows through async calls (AsyncLocal) and is unset everywhere else, where the real current user applies.
/// </summary>
public static class UserContext
{
    private static readonly AsyncLocal<UserProfile?> Current_ = new();

    public static UserProfile? Current => Current_.Value;

    public static IDisposable Use(UserProfile profile)
    {
        var previous = Current_.Value;
        Current_.Value = profile;
        return new Restore(previous);
    }

    private sealed class Restore(UserProfile? previous) : IDisposable
    {
        public void Dispose() => Current_.Value = previous;
    }
}
