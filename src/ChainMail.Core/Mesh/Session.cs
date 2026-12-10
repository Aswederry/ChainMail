using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using ChainMail.Core.Crypto;

namespace ChainMail.Core.Mesh;

/// <summary>An established encrypted session with a peer.</summary>
internal sealed class Session
{
    private bool _pendingConfirmation;

    public Session(uint localIndex, uint remoteIndex, Peer peer, bool isInitiator, SessionKeys keys, long now, bool pendingConfirmation = false, bool usesOldKey = false)
    {
        LocalIndex = localIndex;
        RemoteIndex = remoteIndex;
        Peer = peer;
        IsInitiator = isInitiator;
        UsesOldKey = usesOldKey;
        CreatedAt = now;
        _pendingConfirmation = pendingConfirmation;
        Cipher = new TransportCipher(keys.Send, keys.Receive);
    }

    /// <summary>Our index: peers put it in packets they send us so we can find this session.</summary>
    public uint LocalIndex { get; }

    /// <summary>The peer's index for this session; goes in every packet we send.</summary>
    public uint RemoteIndex { get; }

    public Peer Peer { get; }

    public bool IsInitiator { get; }

    public bool UsesOldKey { get; }

    public long CreatedAt { get; }

    public bool IsPendingConfirmation
    {
        get => Volatile.Read(ref _pendingConfirmation);
        set => Volatile.Write(ref _pendingConfirmation, value);
    }

    public TransportCipher Cipher { get; }

    public bool IsExpired(long now, int rejectAfterMs) =>
        now - CreatedAt >= rejectAfterMs || Cipher.MessagesSent >= TransportCipher.RejectAfterMessages;

    public int Seal(ReadOnlySpan<byte> plaintext, Span<byte> destination) => Cipher.Seal(RemoteIndex, plaintext, destination);
}

/// <summary>
/// Maps receiver indices to sessions for the receive thread (lock-free lookups), hands out
/// unused indices, and disposes replaced sessions only after a grace period so a thread still
/// holding one can't touch freed key material.
/// </summary>
internal sealed class SessionTable
{
    private const long RetireGraceMs = 10_000;
    private const int MaxRetired = 1024;

    private readonly struct Slot(uint key, Session value)
    {
        public readonly uint Key = key;
        public readonly Session Value = value;
    }

    private readonly Dictionary<uint, Session> _sessions = new();
    private volatile Slot[] _snapshot = new Slot[16];
    private readonly HashSet<uint> _reserved = new();
    private readonly List<(Session Session, long At)> _retired = new();

    public int Count => _sessions.Count;

    /// <summary>Reserves a fresh random index (call under the node lock).</summary>
    public uint ReserveIndex()
    {
        while (true)
        {
            uint index = (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue) ^ ((uint)RandomNumberGenerator.GetInt32(0, 2) << 31);
            if (index != 0 && !_sessions.ContainsKey(index) && _reserved.Add(index))
            {
                return index;
            }
        }
    }

    public void ReleaseIndex(uint index) => _reserved.Remove(index);

    public void Add(Session session)
    {
        _reserved.Remove(session.LocalIndex);
        _sessions[session.LocalIndex] = session;
        RebuildSnapshot();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryGet(uint index, [MaybeNullWhen(false)] out Session session)
    {
        Slot[] table = _snapshot;
        int mask = table.Length - 1;
        int slot = (int)(Mix(index) & (uint)mask);
        while (true)
        {
            ref readonly Slot entry = ref table[slot];
            if (entry.Key == index)
            {
                session = entry.Value;
                return session is not null;
            }

            if (entry.Key == 0)
            {
                session = null;
                return false;
            }

            slot = (slot + 1) & mask;
        }
    }

    public void Retire(Session session, long now)
    {
        if (_sessions.Remove(session.LocalIndex))
        {
            RebuildSnapshot();
            _retired.Add((session, now));
            while (_retired.Count > MaxRetired)
            {
                _retired[0].Session.Cipher.Dispose();
                _retired.RemoveAt(0);
            }
        }
    }

    public void Tick(long now)
    {
        for (int i = _retired.Count - 1; i >= 0; i--)
        {
            if (now - _retired[i].At > RetireGraceMs)
            {
                _retired[i].Session.Cipher.Dispose();
                _retired.RemoveAt(i);
            }
        }
    }

    public void DisposeAll()
    {
        foreach (Session session in _sessions.Values)
        {
            session.Cipher.Dispose();
        }

        _sessions.Clear();
        _snapshot = new Slot[16];
        _reserved.Clear();
        foreach ((Session session, _) in _retired)
        {
            session.Cipher.Dispose();
        }

        _retired.Clear();
    }

    private void RebuildSnapshot()
    {
        int count = _sessions.Count;
        int capacity = Math.Max(16, (int)BitOperations.RoundUpToPowerOf2((uint)(count * 2 + 1)));
        var table = new Slot[capacity];
        int mask = capacity - 1;
        foreach (KeyValuePair<uint, Session> kv in _sessions)
        {
            int slot = (int)(Mix(kv.Key) & (uint)mask);
            while (table[slot].Key != 0)
            {
                slot = (slot + 1) & mask;
            }

            table[slot] = new Slot(kv.Key, kv.Value);
        }

        _snapshot = table;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint Mix(uint x) => x * 2654435761u;
}
