using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services;

/// <summary>
/// Lets a second launch bring the running ChainMail to the front (it may be hidden in the tray)
/// instead of starting a copy that would fight over the adapter and the UDP port.
/// </summary>
internal static class InstanceActivation
{
    private static readonly string EventName = AppPaths.InstanceMutexName + ".Show";
    private static readonly Lock Gate = new();
    private static EventWaitHandle? s_event;
    private static RegisteredWaitHandle? s_registration;
    private static bool s_stopped;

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
        lock (Gate)
        {
            s_stopped = false;
            try
            {
                var ev = new EventWaitHandle(false, EventResetMode.AutoReset, EventName);
                s_event = ev;
                s_registration = ThreadPool.RegisterWaitForSingleObject(
                    ev,
                    (_, _) =>
                    {
                        if (!Volatile.Read(ref s_stopped))
                        {
                            onShowRequested();
                        }
                    },
                    null,
                    Timeout.Infinite,
                    executeOnlyOnce: false);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
            {
                // A pre-created or inaccessible event must never crash startup.
                Log.Warn($"Couldn't open instance activation event: {ex.Message}");
                s_event?.Dispose();
                s_event = null;
                s_registration = null;
            }
        }
    }

    public static void Stop()
    {
        EventWaitHandle? ev;
        RegisteredWaitHandle? reg;
        lock (Gate)
        {
            s_stopped = true;
            reg = s_registration;
            ev = s_event;
            s_registration = null;
            s_event = null;
        }

        if (reg is not null)
        {
            using var unregistered = new ManualResetEvent(false);
            if (reg.Unregister(unregistered))
            {
                unregistered.WaitOne(TimeSpan.FromSeconds(2));
            }
        }

        ev?.Dispose();
    }
}
