// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>What the server knows of an account (SPEC.md § 5.1).</summary>
/// <param name="Name">The account's name.</param>
/// <param name="Scopes">The scopes it holds.</param>
public sealed record AccountInfo(string Name, IReadOnlyList<string> Scopes)
{
    /// <summary>Whether it is frozen: it may do nothing for now.</summary>
    public bool Frozen { get; init; }

    /// <summary>When it was made, Unix seconds.</summary>
    public long? Created { get; init; }

    /// <summary>The most it may see of what is rated (SPEC.md § 5.6).</summary>
    public RatingCap? RatingCap { get; init; }
}

/// <summary>The accounts the application keeps.</summary>
public interface IAccounts
{
    /// <summary>The account named <paramref name="name"/>, or <c>null</c>.</summary>
    ValueTask<AccountInfo?> AccountAsync(string name, CancellationToken cancellationToken = default);
}

/// <summary>An invitation lets a device pair without anyone signing in (SPEC.md § 5.5).</summary>
public sealed record AccountInvitation
{
    /// <summary>Its id (<c>i_…</c>).</summary>
    public required string Id { get; init; }

    /// <summary>The secret that redeems it: 16 symbols of the pairing alphabet, in groups of 4.</summary>
    public required string Code { get; init; }

    /// <summary>The account the devices join.</summary>
    public required string User { get; init; }

    /// <summary>What they may do: some of the account's scopes.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }

    /// <summary>When it stops, Unix seconds; 30 days ahead at most.</summary>
    public required long Expires { get; init; }

    /// <summary>How many devices may redeem it, 1 to 100.</summary>
    public required int Devices { get; init; }

    /// <summary>How many did.</summary>
    public int Used { get; init; }

    /// <summary>The cap its devices carry (SPEC.md § 5.6).</summary>
    public RatingCap? RatingCap { get; init; }

    /// <summary>A note for people.</summary>
    public string? Note { get; init; }

    /// <summary>When it was made, Unix seconds.</summary>
    public required long Created { get; init; }

    /// <summary>Whether it can still pair a device at <paramref name="now"/> (Unix seconds).</summary>
    public bool Redeemable(long now) => Used < Devices && Expires > now;

    // The code redeems the invitation: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture,
            $"Id = {Id}, Code = ***, User = {User}, Devices = {Devices}, Used = {Used}, Expires = {Expires}, Created = {Created}");
        return true;
    }
}

/// <summary>Why an administration of accounts refuses.</summary>
public enum AdminFailure
{
    /// <summary>The name is taken: the API says 409.</summary>
    Exists,

    /// <summary>The store will not delete the account (one its own configuration defines, a file it only reads): the API says 409.</summary>
    Kept,
}

/// <summary>Thrown by an <see cref="IAccountAdmin"/> for what it refuses; any other error is the store failing, and the server answers 500.</summary>
public sealed class AdminException : Exception
{
    /// <summary>A refusal.</summary>
    public AdminException(AdminFailure failure)
        : base(failure == AdminFailure.Exists
            ? "this account exists"
            : "this account is defined by the server's configuration") => Failure = failure;

    /// <summary>Why.</summary>
    public AdminFailure Failure { get; }
}

/// <summary>
/// What a store of accounts also implements to offer invitations (SPEC.md § 5.5) and the family <c>admin</c>
/// (SPEC.md § 5.7): the accounts to list, make, change and delete, and the invitations. <see cref="MemoryAccounts"/>
/// implements it; give it to <see cref="ServerAuth.Admin"/>.
/// </summary>
public interface IAccountAdmin
{
    /// <summary>The accounts.</summary>
    ValueTask<IReadOnlyList<AccountInfo>> UsersAsync(CancellationToken cancellationToken = default);

    /// <summary>Makes an account; throws an <see cref="AdminException"/> of <see cref="AdminFailure.Exists"/> for a name that is taken.</summary>
    ValueTask CreateUserAsync(AccountInfo account, CancellationToken cancellationToken = default);

    /// <summary>Freezes or thaws an account (when <paramref name="frozen"/> is given) and gives it <paramref name="scopes"/> (when given); <c>null</c> for an unknown name.</summary>
    ValueTask<AccountInfo?> UpdateUserAsync(string name, bool? frozen = null, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes the account; <c>false</c> for an unknown name, an <see cref="AdminException"/> of
    /// <see cref="AdminFailure.Kept"/> for one the store will not delete. Its devices, invitations, backups and
    /// requests are the server's to erase.
    /// </summary>
    ValueTask<bool> DeleteUserAsync(string name, CancellationToken cancellationToken = default);

    /// <summary>Every invitation kept, redeemable or not.</summary>
    ValueTask<IReadOnlyList<AccountInvitation>> InvitationsAsync(CancellationToken cancellationToken = default);

    /// <summary>Keeps an invitation, whose id and code the server made.</summary>
    ValueTask CreateInvitationAsync(AccountInvitation invitation, CancellationToken cancellationToken = default);

    /// <summary>Revokes an invitation: its code then gives 410; <c>false</c> for an unknown id.</summary>
    ValueTask<bool> RevokeInvitationAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>
    /// Counts a device against the invitation of <paramref name="code"/> (as the server typed it: upper case,
    /// without spaces or dashes) at once, even when devices redeem it together (L-5.5-2), and gives it; <c>null</c>
    /// when it is unknown, expired, revoked or used up at <paramref name="now"/>.
    /// </summary>
    ValueTask<AccountInvitation?> RedeemAsync(string code, long now, CancellationToken cancellationToken = default);
}

/// <summary>Accounts held in memory, for tests, demos and small servers.</summary>
public sealed partial class MemoryAccounts : IAccounts, IAccountAdmin
{
    private readonly object _lock = new();
    private readonly Dictionary<string, AccountInfo> _table = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AccountInvitation> _invitations = new(StringComparer.Ordinal);

    /// <summary>Adds <paramref name="account"/>, replacing the one of its name.</summary>
    public void Insert(AccountInfo account)
    {
        ArgumentNullException.ThrowIfNull(account);
        lock (_lock)
        {
            _table[account.Name] = account;
        }
    }

    /// <summary>Freezes or thaws the account <paramref name="name"/>; whether it exists.</summary>
    public bool SetFrozen(string name, bool frozen)
    {
        lock (_lock)
        {
            if (!_table.TryGetValue(name, out var found))
            {
                return false;
            }

            _table[name] = found with { Frozen = frozen };
            return true;
        }
    }

    /// <summary>Removes the account <paramref name="name"/>; whether it existed.</summary>
    public bool Remove(string name)
    {
        lock (_lock)
        {
            return _table.Remove(name);
        }
    }

    /// <inheritdoc />
    public ValueTask<AccountInfo?> AccountAsync(string name, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_table.GetValueOrDefault(name));
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AccountInfo>> UsersAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<AccountInfo>>([.. _table.Values]);
        }
    }

    /// <inheritdoc />
    public ValueTask CreateUserAsync(AccountInfo account, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(account);
        lock (_lock)
        {
            if (!_table.TryAdd(account.Name, account))
            {
                throw new AdminException(AdminFailure.Exists);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<AccountInfo?> UpdateUserAsync(string name, bool? frozen = null, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (!_table.TryGetValue(name, out var found))
            {
                return ValueTask.FromResult<AccountInfo?>(null);
            }

            var changed = found with { Scopes = scopes ?? found.Scopes, Frozen = frozen ?? found.Frozen };
            _table[name] = changed;
            return ValueTask.FromResult<AccountInfo?>(changed);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> DeleteUserAsync(string name, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_table.Remove(name));
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<AccountInvitation>> InvitationsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<AccountInvitation>>([.. _invitations.Values]);
        }
    }

    /// <inheritdoc />
    public ValueTask CreateInvitationAsync(AccountInvitation invitation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        lock (_lock)
        {
            _invitations[invitation.Id] = invitation;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<bool> RevokeInvitationAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_invitations.Remove(id));
        }
    }

    /// <inheritdoc />
    public ValueTask<AccountInvitation?> RedeemAsync(string code, long now, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        lock (_lock)
        {
            // Every code is compared, in time that tells nothing of which matched.
            AccountInvitation? found = null;
            var wanted = Encoding.UTF8.GetBytes(code);
            foreach (var invitation in _invitations.Values)
            {
                var typed = Encoding.UTF8.GetBytes(PairingText.Typed(invitation.Code));
                if (CryptographicOperations.FixedTimeEquals(typed, wanted))
                {
                    found = invitation;
                }
            }

            if (found is null || !found.Redeemable(now) || !_table.ContainsKey(found.User))
            {
                return ValueTask.FromResult<AccountInvitation?>(null);
            }

            var used = found with { Used = found.Used + 1 };
            _invitations[found.Id] = used;
            return ValueTask.FromResult<AccountInvitation?>(used);
        }
    }
}

/// <summary>A token the server gave (SPEC.md § 5.1): kept by the hash of the token, never the token itself.</summary>
public sealed record TokenRecord
{
    /// <summary>The device's id (<c>d_…</c>).</summary>
    public required string Id { get; init; }

    /// <summary>The account it belongs to.</summary>
    public required string Account { get; init; }

    /// <summary>The device's name.</summary>
    public required string Device { get; init; }

    /// <summary>The scopes it was given.</summary>
    public required IReadOnlyList<string> Scopes { get; init; }

    /// <summary>When it was made, Unix seconds.</summary>
    public required long Created { get; init; }

    /// <summary>When it ends, Unix seconds; <c>null</c> never.</summary>
    public long? Expires { get; init; }

    /// <summary>The 32 bytes of the device key it is bound to (SPEC.md § 5.4), or <c>null</c>.</summary>
    public byte[]? Key { get; init; }

    /// <summary>The most it may see of what is rated; the account's may be stricter.</summary>
    public RatingCap? RatingCap { get; init; }

    /// <summary>The id of the invitation (<c>i_…</c>) the device paired with, or <c>null</c> when someone approved it (SPEC.md § 5.5, § 5.7).</summary>
    public string? Invitation { get; init; }
}

/// <summary>The tokens the application keeps, by their hash (<see cref="TokenStore.Hash"/>).</summary>
public interface ITokens
{
    /// <summary>Keeps <paramref name="record"/> under <paramref name="hash"/>.</summary>
    ValueTask InsertAsync(string hash, TokenRecord record, CancellationToken cancellationToken = default);

    /// <summary>The record under <paramref name="hash"/>, or <c>null</c>.</summary>
    ValueTask<TokenRecord?> FindAsync(string hash, CancellationToken cancellationToken = default);

    /// <summary>Every record, by hash.</summary>
    ValueTask<IReadOnlyList<(string Hash, TokenRecord Record)>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>Forgets the token under <paramref name="hash"/>; whether there was one.</summary>
    ValueTask<bool> RevokeAsync(string hash, CancellationToken cancellationToken = default);
}

/// <summary>Tokens held in memory, for tests, demos and small servers.</summary>
public sealed class MemoryTokens : ITokens
{
    private readonly object _lock = new();
    private readonly Dictionary<string, TokenRecord> _table = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask InsertAsync(string hash, TokenRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            _table[hash] = record;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<TokenRecord?> FindAsync(string hash, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_table.GetValueOrDefault(hash));
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<(string Hash, TokenRecord Record)>> ListAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<(string, TokenRecord)>>([.. _table.Select(e => (e.Key, e.Value))]);
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> RevokeAsync(string hash, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_table.Remove(hash));
        }
    }
}

/// <summary>How a token is kept.</summary>
public static class TokenStore
{
    /// <summary>The SHA-256 of the token's text, in hex.</summary>
    public static string Hash(string token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return Digests.Sha256Hex(Encoding.UTF8.GetBytes(token));
    }
}

/// <summary>
/// Who may approve a device on the pairing page: the application's own sign-in. No password goes through the
/// server's routes (SPEC.md § 5.2).
/// </summary>
public interface IApprover
{
    /// <summary>The account that is signed in for <paramref name="request"/>, or <c>null</c>.</summary>
    ValueTask<string?> AccountAsync(ServerRequest request, CancellationToken cancellationToken = default);
}

/// <summary>How the server knows who calls and pairs devices (SPEC.md § 5).</summary>
public sealed class ServerAuth
{
    /// <summary>Auth with the given stores and the defaults for the rest.</summary>
    public ServerAuth(IAccounts accounts, ITokens tokens)
    {
        Accounts = accounts ?? throw new ArgumentNullException(nameof(accounts));
        Tokens = tokens ?? throw new ArgumentNullException(nameof(tokens));
    }

    /// <summary>The accounts.</summary>
    public IAccounts Accounts { get; }

    /// <summary>The tokens.</summary>
    public ITokens Tokens { get; }

    /// <summary>Draws the random bytes of tokens and codes.</summary>
    public Action<Span<byte>> Entropy { get; init; } = RandomNumberGenerator.Fill;

    /// <summary>Whether the library is public: a caller without a token reads it.</summary>
    public bool Public { get; init; }

    /// <summary>Whether a token may go without a key: <c>true</c> takes a token alone; <c>false</c> asks every token to be bound to a device key (SPEC.md § 5.4).</summary>
    public bool BearerOnly { get; init; } = true;

    /// <summary>The most a signature's <c>created</c> may be off the server's clock, seconds.</summary>
    public int Skew { get; init; } = Signatures.DefaultSkew;

    /// <summary>How long a token lives, seconds; <c>null</c> never ends.</summary>
    public int? TokenLifetime { get; init; }

    /// <summary>The path of the pairing page.</summary>
    public string PairPath { get; init; } = "/pair";

    /// <summary>The fingerprint of the server's key, shown on the pairing page so that a person can compare it with the device's (SPEC.md § 5.3).</summary>
    public string? Fingerprint { get; init; }

    /// <summary>The seconds between two polls of a device.</summary>
    public int PairInterval { get; init; } = 5;

    /// <summary>How long a pairing code lives, seconds: 600 at most.</summary>
    public int PairExpires { get; init; } = 600;

    /// <summary>The pairings an address may start: a count and a window, seconds.</summary>
    public (int Count, int Window) PairRate { get; init; } = (30, 60);

    /// <summary>The wrong codes an address may try: a count and a window, seconds.</summary>
    public (int Count, int Window) PairAttempts { get; init; } = (10, 600);

    /// <summary>
    /// How many live nonces the server keeps (200 000 by default): past it a new nonce is refused with a 429
    /// <c>slow_down</c>, never one forgotten before its time (SPEC.md § 5.4).
    /// </summary>
    public int NonceLimit { get; init; } = 200000;

    /// <summary>Who may approve on the pairing page; <c>null</c> has the application approve by <see cref="LanternServer.ApprovePairingAsync"/>.</summary>
    public IApprover? Approver { get; init; }

    /// <summary>The administration of accounts and invitations (SPEC.md § 5.5, § 5.7): the family <c>admin</c>, and invitations a device pairs with. <see cref="Accounts"/> often is the same object (<see cref="MemoryAccounts"/> is both); <c>null</c> offers neither.</summary>
    public IAccountAdmin? Admin { get; init; }

    /// <summary>The SHA-256 of the server certificate's key, hex (SPEC.md § 5.3).</summary>
    public string? Spki { get; init; }
}

/// <summary>A pairing or invitation code, as a person sees it and types it (SPEC.md § 5.2).</summary>
public static partial class PairingText
{
    /// <summary>A code as a person typed it: no space or dash, upper case.</summary>
    public static string Typed(string text) => TypedPattern().Replace(text, string.Empty).ToUpperInvariant();

    /// <summary>A code as a person reads it: groups of four.</summary>
    public static string Shown(string code)
    {
        var groups = new List<string>();
        for (var i = 0; i < code.Length; i += 4)
        {
            groups.Add(code.Substring(i, Math.Min(4, code.Length - i)));
        }

        return string.Join('-', groups);
    }

    [GeneratedRegex(@"[\s-]", RegexOptions.CultureInvariant)]
    private static partial Regex TypedPattern();
}
