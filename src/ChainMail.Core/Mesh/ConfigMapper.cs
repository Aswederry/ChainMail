using ChainMail.Core.Resources;
using System.Security.Cryptography;
using ChainMail.Core.Config;
using ChainMail.Core.Crypto;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>Converts between the runtime mesh state and the saved <see cref="AppConfig"/>.</summary>
internal static class ConfigMapper
{
    /// <summary>Snapshot of everything worth saving. Call under the node lock.</summary>
    public static AppConfig Capture(MeshContext ctx, NodeSettings settings)
    {
        Span<byte> privateKey = stackalloc byte[P256.PrivateKeySize];
        string identityPrivateKey;
        try
        {
            ctx.Identity.ExportPrivateKey(privateKey);
            identityPrivateKey = Convert.ToBase64String(privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }

        var config = new AppConfig
        {
            DisplayName = ctx.DisplayName,
            IdentityPrivateKey = identityPrivateKey,
            IdentityPublicKey = Convert.ToBase64String(ctx.Identity.PublicKey),
            UdpPort = settings.UdpPort,
            StunServers = settings.StunServers.ToList(),
            PreferAdapterForBroadcast = settings.PreferAdapterForBroadcast,
            MarkAdapterPrivate = settings.MarkAdapterPrivate,
            LastPublicEndpoints = ctx.Gossip.LastPublic.Select(static e => e.ToString()).ToList(),
            LastPublicAt = ctx.Gossip.LastPublicAt,
        };

        foreach (MeshNetwork network in ctx.Networks.Values.Concat(ctx.PausedNetworks.Values))
        {
            if (network.IsJoining || network.Psk.Length != ControlMessages.PskSize)
            {
                continue;
            }

            var saved = new NetworkConfig
            {
                Id = network.Id.ToString(),
                Name = network.Name,
                Psk = Convert.ToBase64String(network.Psk),
                Subnet = IPv4.Format(network.SubnetBase),
                MyIp = IPv4.Format(network.MyIp),
                SelfVersion = network.Self.Version,
                Off = ctx.PausedNetworks.ContainsKey(network.Id),
                Policies = network.PolicyHistory.Select(EncodePolicy).ToList(),
                OldKeys = network.OldKeys.Select(k => Convert.ToBase64String(k.Psk)).ToList(),
                OldKeyMembers = network.OldKeyMembers.Select(m => m.ToString()).ToList(),
                Shares = network.Shares.Select(s => new ShareConfig
                {
                    Id = s.Id,
                    Name = s.Name,
                    Device = IPv4.Format(s.DeviceAddress),
                    DevicePort = s.DevicePort,
                    Port = s.Port,
                    Tcp = s.Protocols.HasFlag(Sharing.ShareProtocols.Tcp),
                    Udp = s.Protocols.HasFlag(Sharing.ShareProtocols.Udp),
                }).ToList(),
            };

            foreach (Peer peer in network.Peers.Values)
            {
                saved.Members.Add(ToConfig(peer.Record, peer.Paths.GetCandidates(), peer.Paths.Direct));
            }

            foreach (MemberRecord tombstone in network.Tombstones.Values)
            {
                saved.Members.Add(ToConfig(tombstone, [], default));
            }

            config.Networks.Add(saved);
        }

        return config;
    }

    /// <summary>Rebuilds networks and members from saved config. Call under the node lock.</summary>
    public static void Restore(MeshContext ctx, AppConfig config)
    {
        ctx.Gossip.RememberPublic(
            config.LastPublicEndpoints
                .Select(static e => IPv4Endpoint.TryParse(e, out IPv4Endpoint ep) ? ep : default)
                .Where(static e => e.IsPublicUnicast)
                .Take(2)
                .ToArray(),
            config.LastPublicAt);
        long now = MeshContext.Now;
        var usedSubnets = new HashSet<uint>();
        foreach (NetworkConfig saved in config.Networks)
        {
            if (saved is null)
            {
                continue;
            }

            string cleanName = Log.SanitizeText(saved.Name).Trim();
            if (cleanName.Length == 0)
            {
                cleanName = "Network";
            }
            else if (cleanName.Length > 64)
            {
                cleanName = cleanName[..64];
            }

            try
            {
                NetworkId networkId = NetworkId.Parse(saved.Id);
                byte[] psk = Convert.FromBase64String(saved.Psk);
                try
                {
                    if (psk.Length != ControlMessages.PskSize)
                    {
                        throw new FormatException("invalid network key length");
                    }

                    if (!IPv4.TryParse(saved.Subnet, out uint subnet) ||
                        !IPv4.IsValidChainMailSubnet(subnet) ||
                        !IPv4.TryParse(saved.MyIp, out uint myIp) ||
                        !IPv4.IsValidHostInSubnet(myIp, subnet))
                    {
                        throw new FormatException("invalid subnet or host address");
                    }

                    if (!usedSubnets.Add(subnet))
                    {
                        throw new FormatException("duplicate subnet");
                    }

                    if (ctx.Networks.ContainsKey(networkId) || ctx.PausedNetworks.ContainsKey(networkId))
                    {
                        throw new FormatException("duplicate network");
                    }

                    var network = new MeshNetwork(networkId, cleanName);
                    network.SetPsk(psk);
                    network.SubnetBase = subnet;
                    network.MyIp = myIp;
                    ulong selfVersion = MemberVersions.IsAcceptable(saved.SelfVersion) ? saved.SelfVersion : 0;
                    network.Self = new MemberRecord
                    {
                        Id = ctx.Me,
                        StaticKey = ctx.Identity.PublicKey,
                        Name = ctx.DisplayName,
                        VirtualIp = myIp,
                        Version = MemberVersions.Next(selfVersion),
                    }.Sign(ctx.Identity, network.Id);

                    foreach (MemberConfig member in saved.Members)
                    {
                        if (member is null)
                        {
                            continue;
                        }

                        RestoreMember(ctx, network, member, now);
                    }

                    foreach (string encoded in saved.Policies)
                    {
                        if (DecodePolicy(encoded, network.Id) is { } policy &&
                            (network.Policy is null || NetworkPolicy.MayReplace(network.Policy, policy)))
                        {
                            network.AddPolicy(policy);
                        }
                    }

                    foreach (string oldKey in saved.OldKeys)
                    {
                        byte[] bytes;
                        try
                        {
                            bytes = Convert.FromBase64String(oldKey);
                        }
                        catch (FormatException)
                        {
                            continue; // one damaged entry mustn't cost the whole network
                        }

                        network.AddOldKey(bytes);
                        CryptographicOperations.ZeroMemory(bytes);
                    }

                    foreach (ShareConfig share in saved.Shares)
                    {
                        var protocols = (share.Tcp ? Sharing.ShareProtocols.Tcp : 0) | (share.Udp ? Sharing.ShareProtocols.Udp : 0);
                        if (share.Id != 0 && share.Name.Length > 0 && IPv4.TryParse(share.Device, out uint device) && Sharing.SharedDevice.IsAllowedTarget(device) &&
                            network.Shares.All(s => s.Id != share.Id) &&
                            share.Port is > 0 and <= ushort.MaxValue && share.DevicePort is > 0 and <= ushort.MaxValue &&
                            protocols != 0 && network.Shares.Count < Sharing.SharedDevice.MaxPerNetwork)
                        {
                            string name = Log.SanitizeText(share.Name).Trim();
                            network.Shares.Add(new Sharing.SharedDevice(share.Id, name.Length > 0 ? name : "?", (ushort)share.Port, protocols, device, (ushort)share.DevicePort));
                        }
                    }

                    foreach (string member in saved.OldKeyMembers)
                    {
                        try
                        {
                            network.OldKeyMembers.Add(NodeId.Parse(member));
                        }
                        catch (FormatException)
                        {
                        }
                    }

                    (saved.Off ? ctx.PausedNetworks : ctx.Networks)[network.Id] = network;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(psk);
                }
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException or CryptographicException)
            {
                ctx.Log.Error(Loc.F(CoreStrings.Config_SkippedNetwork, cleanName, ex.Message));
            }
        }
    }

    private static string EncodePolicy(NetworkPolicy policy)
    {
        Span<byte> buffer = stackalloc byte[NetworkPolicy.MaxEncodedSize];
        var w = new SpanWriter(buffer);
        policy.Write(ref w);
        return Convert.ToBase64String(buffer[..w.Position]);
    }

    private static NetworkPolicy? DecodePolicy(string encoded, NetworkId networkId)
    {
        try
        {
            var r = new SpanReader(Convert.FromBase64String(encoded));
            return NetworkPolicy.TryRead(ref r, networkId, out NetworkPolicy? policy) && r.Remaining == 0 ? policy : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static void RestoreMember(MeshContext ctx, MeshNetwork network, MemberConfig member, long now)
    {
        byte[] staticKey;
        try
        {
            staticKey = Convert.FromBase64String(member.StaticKey);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return;
        }

        if (staticKey.Length != P256.PublicKeySize || !P256.IsValidPublicKey(staticKey))
        {
            return;
        }

        NodeId id = NodeId.FromPublicKey(staticKey);
        if (id == ctx.Me)
        {
            return;
        }

        IPv4.TryParse(member.Ip, out uint ip);
        if (!member.Left && !IPv4.IsValidHostInSubnet(ip, network.SubnetBase))
        {
            return;
        }

        IPv4Endpoint[] rawEndpoints = member.Endpoints
            .Select(static e => IPv4Endpoint.TryParse(e, out IPv4Endpoint ep) ? ep : default)
            .Where(static e => !e.IsEmpty)
            .Take(MemberRecord.MaxCandidates)
            .ToArray();

        byte[] signature = [];
        if (!string.IsNullOrWhiteSpace(member.Signature))
        {
            try
            {
                signature = Convert.FromBase64String(member.Signature);
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
                return;
            }
        }

        ulong version = MemberVersions.IsAcceptable(member.Version) ? member.Version : 0;
        var record = new MemberRecord
        {
            Id = id,
            StaticKey = staticKey,
            Name = signature.Length > 0 ? member.Name : Log.SanitizeText(member.Name).Trim(),
            VirtualIp = ip,
            Version = version,
            Flags = member.Left ? MemberFlags.Left : MemberFlags.None,
            Candidates = rawEndpoints,
            Signature = signature,
        };

        // If a signature is stored, reject tampered/invalid records; unsigned records from legacy configs
        // are kept locally for reconnection and replaced once the peer gossips its signed record.
        if (signature.Length > 0 && !record.VerifySignature(network.Id))
        {
            return;
        }

        if (record.HasLeft)
        {
            if (network.Tombstones.Count < MeshNetwork.MaxTombstones)
            {
                network.Tombstones[record.Id] = record;
            }
        }
        else if (network.Peers.Count < MeshNetwork.MaxPeers)
        {
            var peer = new Peer(network, record, now);
            peer.Paths.SetRecordCandidates(rawEndpoints.Where(ctx.IsValidCandidate).Distinct().ToArray());
            peer.Paths.AddHints(member.Recent
                .Select(static e => IPv4Endpoint.TryParse(e, out IPv4Endpoint ep) ? ep : default)
                .Where(e => !e.IsEmpty && ctx.IsValidCandidate(e))
                .Take(MaxRecent)
                .ToArray());
            network.Peers[record.Id] = peer;
        }
    }

    /// <summary>How many addresses outside a member's record are saved for it.</summary>
    private const int MaxRecent = 4;

    /// <param name="direct">The address the session last ran over: saved beside a signed record when the record lacks it.</param>
    internal static MemberConfig ToConfig(MemberRecord record, List<IPv4Endpoint> endpoints, IPv4Endpoint direct) => new()
    {
        Id = record.Id.ToString(),
        StaticKey = Convert.ToBase64String(record.StaticKey),
        Name = record.Name,
        Ip = IPv4.Format(record.VirtualIp),
        Version = record.Version,
        Left = record.HasLeft,
        Signature = record.IsSigned ? Convert.ToBase64String(record.Signature) : null,
        // Preserve the signed record's exact Candidates when signed so Signature verifies cleanly on restore.
        Endpoints = (record.IsSigned
            ? record.Candidates.Take(MemberRecord.MaxCandidates)
            : endpoints.Take(MemberRecord.MaxCandidates))
            .Select(e => e.ToString())
            .ToList(),
        // The address that actually worked, which a signed record's candidates may lack (the record may hold
        // only LAN addresses, or an old public one). Only an authenticated session's address: hints learned
        // from punch packets alone could be replayed by anyone who saw one, so they aren't kept.
        Recent = record.IsSigned && direct.IsValid && Array.IndexOf(record.Candidates, direct) < 0
            ? [direct.ToString()]
            : [],
    };
}
