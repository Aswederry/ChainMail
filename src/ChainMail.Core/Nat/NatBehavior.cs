namespace ChainMail.Core.Nat;

/// <summary>How a router maps this computer's UDP socket to the internet, as far as can be told.</summary>
public enum NatBehavior : byte
{
    /// <summary>Not enough observations to tell.</summary>
    Unknown = 0,

    /// <summary>The same public address and port for every destination, which hole punching can work with.</summary>
    Normal = 1,

    /// <summary>A different public port for each destination ("symmetric NAT"): direct connections often fail.</summary>
    Symmetric = 2,
}
