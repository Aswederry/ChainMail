namespace ChainMail.App.Services;

/// <summary>
/// Lets a second launch bring the running ChainMail to the front (it may be hidden in the tray)
/// instead of starting a copy that would fight over the adapter and the UDP port.
/// </summary>
internal static class InstanceActivation
{
    private static readonly string EventName = AppPaths.InstanceMutexName + ".Show";
    private static EventWaitHandle? s_event;
    private static RegisteredWaitHandle? s_registration;

    /// <summary>Second instance: asks the running one to show its window. Returns false if it couldn't be reached.</summary>
    public static bool SignalRunningInstance()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(EventName, out EventWaitHandle? existing))
            {
                using (existing)
                {
                    return existing.Set();
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
        }

        return false;
    }

    /// <summary>First instance: calls <paramref name="onShowRequested"/> (on a pool thread) whenever another launch asks.</summary>
    public static void Listen(Action onShowRequested)
    {
        s_event = new EventWaitHandle(false, EventResetMode.AutoReset, EventName);
        s_registration = ThreadPool.RegisterWaitForSingleObject(s_event, (_, _) => onShowRequested(), null, Timeout.Infinite, executeOnlyOnce: false);
    }

    public static void Stop()
    {
        s_registration?.Unregister(null);
        s_event?.Dispose();
    }
}
