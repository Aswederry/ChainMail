using ChainMail.Core.Buffers;
using ChainMail.Core.Resources;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Live chat: a message goes straight to each member connected at the time, inside its encrypted
/// session. Nothing is stored or forwarded later. All methods run under the node lock.
/// </summary>
internal sealed class ChatService(MeshContext ctx)
{
    /// <summary>The first protocol that understands chat.</summary>
    public const ushort ChatProtocol = 4;

    // Per member: at most Burst messages at once, refilled at one per RefillMs.
    private const int Burst = 10;
    private const long RefillMs = 1000;

    private readonly Dictionary<(NetworkId, NodeId), (double Tokens, long At)> _allowance = new();

    public event Action<ChatMessage>? Received;

    public ChatSendResult Send(MeshNetwork network, string text)
    {
        text = text.Trim();
        if (text.Length == 0 || network.IsJoining)
        {
            return new ChatSendResult(0, []);
        }

        long now = MeshContext.Now;
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteChat(buffer, text);
        int sent = 0;
        List<(NodeId, string)> tooOld = [];
        foreach (Peer peer in network.PeerArray)
        {
            if (network.IsRemoved(peer.Id) || !peer.IsAlive(now, ctx.Timings.SessionTimeoutMs))
            {
                continue;
            }

            if (peer.HelloReceived ? peer.ProtocolVersion < ChatProtocol : peer.ProtocolVersion == ProtocolInfo.Legacy)
            {
                tooOld.Add((peer.Id, peer.DisplayName));
                continue;
            }

            ctx.Sender.Send(peer, buffer[..length]);
            sent++;
        }

        return new ChatSendResult(sent, tooOld);
    }

    public void OnChat(Peer from, ReadOnlySpan<byte> body)
    {
        MeshNetwork network = from.Network;
        if (network.IsJoining || network.IsRemoved(from.Id) || !from.Record.IsSigned || !Allow(from, MeshContext.Now) ||
            !ControlMessages.TryReadChat(body, out string text))
        {
            return;
        }

        text = text.Trim();
        if (text.Length > 0)
        {
            try
            {
                Received?.Invoke(new ChatMessage(network.Id, from.Id, from.DisplayName, text, DateTimeOffset.Now));
            }
            catch (Exception ex)
            {
                // A subscriber's failure mustn't take down the receive thread.
                ctx.Log.Error(Loc.F(CoreStrings.Chat_HandlerFailed, ex.Message));
            }
        }
    }

    private bool Allow(Peer peer, long now)
    {
        if (_allowance.Count > 4096)
        {
            _allowance.Clear();
        }

        var key = (peer.Network.Id, peer.Id);
        (double tokens, long at) = _allowance.TryGetValue(key, out var state) ? state : (Burst, now);
        tokens = Math.Min(Burst, tokens + (now - at) / (double)RefillMs);
        bool allowed = tokens >= 1;
        _allowance[key] = (allowed ? tokens - 1 : tokens, now);
        return allowed;
    }
}
