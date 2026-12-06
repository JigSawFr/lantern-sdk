// SPDX-License-Identifier: MIT

using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>The page an administration list asks for; both are optional.</summary>
public sealed record AdminList
{
    /// <summary>Items per page.</summary>
    public int? PageSize { get; init; }

    /// <summary>The cursor of the page to read.</summary>
    public string? Cursor { get; init; }
}

/// <summary>What <see cref="LanternClient.AdminDevicesAsync"/> asks.</summary>
public sealed record AdminDevicesOptions
{
    /// <summary>Only this account's devices.</summary>
    public string? User { get; init; }

    /// <summary>The page.</summary>
    public AdminList List { get; init; } = new();
}

/// <summary>What <see cref="LanternClient.AdminRequestsAsync"/> asks.</summary>
public sealed record AdminRequestsOptions
{
    /// <summary><c>open</c>, <c>done</c> or <c>declined</c>.</summary>
    public string? Status { get; init; }

    /// <summary>Only this account's requests.</summary>
    public string? User { get; init; }

    /// <summary>Only this platform's requests.</summary>
    public string? Platform { get; init; }

    /// <summary>The page.</summary>
    public AdminList List { get; init; } = new();
}

/// <summary>What an administrator grants when a pairing is approved (SPEC.md § 5.7); every field is optional.</summary>
public sealed record Approval
{
    /// <summary>The account the device joins, when the server may create or choose one.</summary>
    public string? User { get; init; }

    /// <summary>The scopes granted, fewer than asked for.</summary>
    public IReadOnlyList<string>? Scopes { get; init; }

    /// <summary>A rating cap for the device.</summary>
    public RatingCap? RatingCap { get; init; }
}

public sealed partial class LanternClient
{
    private static readonly Regex AccountName = new("^[A-Za-z0-9._-]{1,64}\\z", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static void CheckName(string name, string field)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!AccountName.IsMatch(name))
        {
            throw new DocumentException(field, "a name is 1 to 64 letters, digits, '.', '_' and '-'");
        }
    }

    private static void CheckScopes(IReadOnlyList<string> scopes)
    {
        if (scopes.Distinct(StringComparer.Ordinal).Count() != scopes.Count || scopes.Any(s => !Vocabulary.Scopes.Contains(s)))
        {
            throw new DocumentException("scopes", "not a scope of the protocol");
        }
    }

    private static void CheckState(string state)
    {
        if (state is not ("active" or "frozen"))
        {
            throw new DocumentException("state", "state is active or frozen");
        }
    }

    private static Call AdminCall(string what, string path, AdminList list) => new(what, path) { Query = Listing(list.PageSize, list.Cursor) };

    private static async IAsyncEnumerable<TItem> AdminPages<TPage, TItem>(
        string what,
        AdminList start,
        Func<AdminList, CancellationToken, Task<TPage>> page,
        Func<TPage, (IReadOnlyList<TItem> Items, string? Next)> split,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var list = start;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            if (seen.Count >= Limits.MaxPages)
            {
                throw new UnexpectedResponseException(what + ": the server gave more pages than a client follows");
            }

            var (items, next) = split(await page(list, cancellationToken).ConfigureAwait(false));
            foreach (var item in items)
            {
                yield return item;
            }

            if (next is null)
            {
                yield break;
            }

            if (!seen.Add(next))
            {
                throw new UnexpectedResponseException(what + ": the server gave the same cursor twice");
            }

            list = list with { Cursor = next };
        }
    }

    private async Task AdminDeleteAsync(string what, string path, List<(string, string)>? query, CancellationToken cancellationToken)
    {
        var call = new Call(what, path) { Method = "DELETE", Statuses = [], EmptyStatuses = [204], Query = query ?? [] };
        await SendAsync(call, cancellationToken).ConfigureAwait(false);
    }

    private Task<Reply> AdminPostAsync(string what, string path, JsonNode body, int[] statuses, int[] empty, CancellationToken cancellationToken) =>
        SendAsync(new Call(what, path) { Method = "POST", Statuses = statuses, EmptyStatuses = empty, Body = Json(body), JsonBody = true }, cancellationToken);

    // Accounts.

    /// <summary>The server's accounts (SPEC.md § 5.7, scope <c>admin</c>).</summary>
    public Task<AdminUsers> AdminUsersAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("accounts", "/admin/users", list ?? new AdminList()), AdminUsers.FromJson, cancellationToken);

    /// <summary>Every account, page by page, as they come.</summary>
    public IAsyncEnumerable<AdminUser> AllAdminUsersAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<AdminUsers, AdminUser>("accounts", list ?? new AdminList(), (l, c) => AdminUsersAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>Creates an account with its scopes, active unless <paramref name="state"/> says otherwise.</summary>
    public async Task<AdminUser> AdminUserCreateAsync(string name, IReadOnlyList<string> scopes, string? state = null, CancellationToken cancellationToken = default)
    {
        CheckName(name, "name");
        ArgumentNullException.ThrowIfNull(scopes);
        CheckScopes(scopes);
        if (state is not null)
        {
            CheckState(state);
        }

        var body = new AdminUserCreate { Schema = Documents.Schema, Name = name, Scopes = scopes, State = state }.ToJson();
        var reply = await AdminPostAsync("account", "/admin/users", body, [201], [], cancellationToken).ConfigureAwait(false);
        return Document(reply.Body, "account", AdminUser.FromJson);
    }

    /// <summary>Freezes or unfreezes an account, or changes its scopes (one of the two, or both).</summary>
    public Task<AdminUser> AdminUserUpdateAsync(string name, string? state = null, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default)
    {
        CheckName(name, "name");
        if (state is null && scopes is null)
        {
            throw new DocumentException("state", "change the state, the scopes, or both");
        }

        if (state is not null)
        {
            CheckState(state);
        }

        if (scopes is not null)
        {
            CheckScopes(scopes);
        }

        var body = new AdminUserUpdate { Schema = Documents.Schema, State = state, Scopes = scopes }.ToJson();
        return GetAsync(new Call("account", "/admin/users/" + Origins.Quote(name)) { Method = "PATCH", Body = Json(body), JsonBody = true }, AdminUser.FromJson, cancellationToken);
    }

    /// <summary>Deletes an account; <paramref name="confirm"/> is its name again (SPEC.md § 5.7).</summary>
    public Task AdminUserDeleteAsync(string name, string confirm, CancellationToken cancellationToken = default)
    {
        CheckName(name, "name");
        ArgumentNullException.ThrowIfNull(confirm);
        return AdminDeleteAsync("account deletion", "/admin/users/" + Origins.Quote(name), [("confirm", confirm)], cancellationToken);
    }

    // Devices.

    /// <summary>The paired devices (SPEC.md § 5.7), an account's when <c>User</c> is given.</summary>
    public Task<AdminDevices> AdminDevicesAsync(AdminDevicesOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminDevicesOptions();
        var call = AdminCall("devices", "/admin/devices", options.List);
        if (options.User is { } user)
        {
            CheckName(user, "user");
            call.Query.Add(("user", user));
        }

        return GetAsync(call, AdminDevices.FromJson, cancellationToken);
    }

    /// <summary>Every device, page by page, as they come.</summary>
    public IAsyncEnumerable<AdminDevice> AllAdminDevicesAsync(AdminDevicesOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminDevicesOptions();
        return AdminPages<AdminDevices, AdminDevice>(
            "devices", options.List, (l, c) => AdminDevicesAsync(options with { List = l }, c), p => (p.Items, p.Next), cancellationToken);
    }

    /// <summary>Revokes a device: its token stops working.</summary>
    public Task AdminDeviceRevokeAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        return AdminDeleteAsync("device", "/admin/devices/" + Origins.Quote(id), null, cancellationToken);
    }

    // Pairings.

    /// <summary>The pairings that wait for an administrator (SPEC.md § 5.7).</summary>
    public Task<AdminPairings> AdminPairingsAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("pairings", "/admin/pairings", list ?? new AdminList()), AdminPairings.FromJson, cancellationToken);

    /// <summary>Every waiting pairing, page by page, as they come.</summary>
    public IAsyncEnumerable<AdminPairing> AllAdminPairingsAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<AdminPairings, AdminPairing>("pairings", list ?? new AdminList(), (l, c) => AdminPairingsAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>Approves a pairing, with the account, the scopes and the rating cap to grant when they are not the asked ones.</summary>
    public async Task AdminPairingApproveAsync(string id, Approval? approval = null, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        approval ??= new Approval();
        if (approval.User is { } user)
        {
            CheckName(user, "user");
        }

        if (approval.Scopes is { } scopes)
        {
            CheckScopes(scopes);
        }

        var body = new AdminPairingDecision
        {
            Schema = Documents.Schema,
            Decision = "approve",
            User = approval.User,
            Scopes = approval.Scopes,
            RatingCap = approval.RatingCap,
        }.ToJson();
        await AdminPostAsync("pairing decision", "/admin/pairings/" + Origins.Quote(id), body, [], [204], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Refuses a pairing.</summary>
    public async Task AdminPairingRefuseAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        var body = new AdminPairingDecision { Schema = Documents.Schema, Decision = "refuse" }.ToJson();
        await AdminPostAsync("pairing decision", "/admin/pairings/" + Origins.Quote(id), body, [], [204], cancellationToken).ConfigureAwait(false);
    }

    // Invitations.

    /// <summary>The open invitations (SPEC.md § 5.5).</summary>
    public Task<Invitations> AdminInvitationsAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("invitations", "/admin/invitations", list ?? new AdminList()), Invitations.FromJson, cancellationToken);

    /// <summary>Every invitation, page by page, as they come.</summary>
    public IAsyncEnumerable<Invitation> AllAdminInvitationsAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<Invitations, Invitation>("invitations", list ?? new AdminList(), (l, c) => AdminInvitationsAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>Creates an invitation for 1 to 100 devices; its <c>Link</c> is what the invited opens.</summary>
    public async Task<Invitation> AdminInvitationCreateAsync(InvitationCreate invitation, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        CheckName(invitation.User, "user");
        CheckScopes(invitation.Scopes);
        if (invitation.Scopes.Count == 0)
        {
            throw new DocumentException("scopes", "an invitation grants one scope at least");
        }

        if (invitation.Devices is < 1 or > 100)
        {
            throw new DocumentException("devices", "an invitation is for 1 to 100 devices");
        }

        if (invitation.Expires.Length == 0)
        {
            throw new DocumentException("expires", "expires is a date and time");
        }

        if (invitation.Note is { } note && Encoding.UTF8.GetByteCount(note) > Limits.MaxNote)
        {
            throw new DocumentException("note", "a note is 120 bytes at most");
        }

        var body = invitation.ToJson();
        body["schema"] = Documents.Schema;
        var reply = await AdminPostAsync("invitation", "/admin/invitations", body, [201], [], cancellationToken).ConfigureAwait(false);
        return Document(reply.Body, "invitation", Invitation.FromJson);
    }

    /// <summary>Revokes an invitation.</summary>
    public Task AdminInvitationRevokeAsync(string id, CancellationToken cancellationToken = default)
    {
        CheckId(id, "id");
        return AdminDeleteAsync("invitation", "/admin/invitations/" + Origins.Quote(id), null, cancellationToken);
    }

    // Requests (SPEC.md § 11).

    /// <summary>The requests of every account (SPEC.md § 11).</summary>
    /// <exception cref="DocumentException"><c>Status</c> is not <c>open</c>, <c>done</c> or <c>declined</c>, or <c>User</c> is not a name.</exception>
    public Task<AdminRequests> AdminRequestsAsync(AdminRequestsOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminRequestsOptions();
        var call = AdminCall("requests", "/admin/requests", options.List);
        if (options.Status is { } status)
        {
            if (status is not ("open" or "done" or "declined"))
            {
                throw new DocumentException("status", "status is open, done or declined");
            }

            call.Query.Add(("status", status));
        }

        if (options.User is { } user)
        {
            CheckName(user, "user");
            call.Query.Add(("user", user));
        }

        if (options.Platform is { } platform)
        {
            call.Query.Add(("platform", platform));
        }

        return GetAsync(call, AdminRequests.FromJson, cancellationToken);
    }

    /// <summary>Every request, page by page, as they come.</summary>
    public IAsyncEnumerable<TitleRequest> AllAdminRequestsAsync(AdminRequestsOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AdminRequestsOptions();
        return AdminPages<AdminRequests, TitleRequest>(
            "requests", options.List, (l, c) => AdminRequestsAsync(options with { List = l }, c), p => (p.Items, p.Next), cancellationToken);
    }

    private async Task<TitleRequest> AdminDecideRequestAsync(string id, string decision, string? reason, CancellationToken cancellationToken)
    {
        CheckId(id, "id");
        if (reason is not null && (reason.Length == 0 || reason.EnumerateRunes().Count() > 512))
        {
            throw new DocumentException("reason", "a reason is 1 to 512 characters");
        }

        var body = new AdminRequestDecision { Schema = Documents.Schema, Decision = decision, Reason = reason }.ToJson();
        var reply = await AdminPostAsync("request decision", "/admin/requests/" + Origins.Quote(id), body, [200], [], cancellationToken).ConfigureAwait(false);
        return Document(reply.Body, "request decision", TitleRequest.FromJson);
    }

    /// <summary>Declines a request, with the reason the account reads.</summary>
    public Task<TitleRequest> AdminRequestDeclineAsync(string id, string? reason = null, CancellationToken cancellationToken = default) =>
        AdminDecideRequestAsync(id, "decline", reason, cancellationToken);

    /// <summary>Marks a request done: the server has the game now.</summary>
    public Task<TitleRequest> AdminRequestDoneAsync(string id, CancellationToken cancellationToken = default) =>
        AdminDecideRequestAsync(id, "done", null, cancellationToken);
}
