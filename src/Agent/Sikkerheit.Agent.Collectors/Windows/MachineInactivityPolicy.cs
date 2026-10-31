namespace Sikkerheit.Agent.Collectors.Windows;

/// <summary>The machine inactivity setting only; user screen saver/MDM behavior is a separate control.</summary>
internal static class MachineInactivityPolicy
{
    public static int? Read(bool keyReadable, bool valuePresent, object? value)
    {
        if (!keyReadable) return null;
        // A successfully read key without the setting has the documented disabled default.
        if (!valuePresent) return value is null ? 0 : null;
        // Do not coerce REG_SZ/REG_QWORD, races, invalid ranges or denied reads into a disabled policy.
        return value is int seconds && seconds is >= 0 and <= 599940 ? seconds : null;
    }
}
