// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;
using Xunit;
using static Lantern.Tests.Shelf;

namespace Lantern.Tests;

/// <summary>Administration (SPEC.md § 5.7, § 11) through a fake server.</summary>
public sealed class AdminTests
{
    private static FakeTransport Admin(List<TransportRequest> log) => Serve(r =>
    {
        log.Add(r);
        var path = Path(r);
        return (r.Method, path) switch
        {
            ("GET", "/api/lantern/v1/admin/users") => Doc("admin-users"),
            ("POST", "/api/lantern/v1/admin/users") => Doc("admin-user", status: 201),
            ("PATCH", _) => Doc("admin-user"),
            ("GET", "/api/lantern/v1/admin/devices") => Doc("admin-devices"),
            ("GET", "/api/lantern/v1/admin/pairings") => Doc("admin-pairings"),
            ("GET", "/api/lantern/v1/admin/invitations") => Doc("invitations"),
            ("POST", "/api/lantern/v1/admin/invitations") => Doc("invitation", status: 201),
            ("GET", "/api/lantern/v1/admin/requests") => Doc("admin-requests"),
            ("POST", var p) when p.Contains("/admin/requests/", StringComparison.Ordinal) => Doc("request"),
            ("POST", _) or ("DELETE", _) => None(204),
            _ => Say.Json(404, Say.Problem(404, "not_found")),
        };
    });

    [Fact]
    public async Task AccountsAreListedCreatedChangedAndDeleted()
    {
        var log = new List<TransportRequest>();
        var client = Client(Admin(log));
        var users = await client.AdminUsersAsync(new AdminList { PageSize = 10, Cursor = "c_1" });
        Assert.NotEmpty(users.Items);
        Assert.Equal("page_size=10&cursor=c_1", Query(log[^1]));

        var made = await client.AdminUserCreateAsync("lea", ["library", "saves"], "active");
        Assert.NotEmpty(made.Name);
        Assert.Equal("lea", Body(log[^1])["name"]!.GetValue<string>());
        Assert.Equal("active", Body(log[^1])["state"]!.GetValue<string>());

        await client.AdminUserUpdateAsync("lea", state: "frozen");
        Assert.Equal("PATCH", log[^1].Method);
        Assert.Equal("frozen", Body(log[^1])["state"]!.GetValue<string>());

        await client.AdminUserDeleteAsync("lea", "lea");
        Assert.Equal("DELETE", log[^1].Method);
        Assert.Equal("confirm=lea", Query(log[^1]));

        await Assert.ThrowsAsync<DocumentException>(() => client.AdminUserCreateAsync("le a", ["library"]));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminUserCreateAsync("lea", ["library", "library"]));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminUserCreateAsync("lea", ["moon.walk"]));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminUserCreateAsync("lea", ["library"], "asleep"));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminUserUpdateAsync("lea"));
    }

    [Fact]
    public async Task EveryItemComesPageByPageAndALoopingCursorIsRefused()
    {
        var pages = 0;
        var client = Client(Serve(_ => Doc("admin-users", o => o["next"] = ++pages < 3 ? "c_" + pages : null)));
        var count = 0;
        await foreach (var unused in client.AllAdminUsersAsync())
        {
            count++;
        }

        Assert.Equal(3, pages);
        Assert.True(count >= 3);

        var loop = Client(Serve(_ => Doc("admin-devices", o => o["next"] = "same")));
        await Assert.ThrowsAsync<UnexpectedResponseException>(async () =>
        {
            await foreach (var unused in loop.AllAdminDevicesAsync(new AdminDevicesOptions { User = "lea" }))
            {
                _ = unused;
            }
        });
    }

    [Fact]
    public async Task DevicesPairingsAndInvitationsAreReadAndDecided()
    {
        var log = new List<TransportRequest>();
        var client = Client(Admin(log));
        Assert.NotEmpty((await client.AdminDevicesAsync(new AdminDevicesOptions { User = "lea" })).Items);
        Assert.Equal("user=lea", Query(log[^1]));
        await client.AdminDeviceRevokeAsync("d_01");
        Assert.Equal("/api/lantern/v1/admin/devices/d_01", Path(log[^1]));
        Assert.Equal("DELETE", log[^1].Method);

        Assert.NotEmpty((await client.AdminPairingsAsync()).Items);
        await client.AdminPairingApproveAsync("p_01", new Approval { User = "lea", Scopes = ["library"], RatingCap = new RatingCap { Age = 12 } });
        var approve = Body(log[^1]);
        Assert.Equal("approve", approve["decision"]!.GetValue<string>());
        Assert.Equal("lea", approve["user"]!.GetValue<string>());
        Assert.Equal(12, approve["rating_cap"]!["age"]!.GetValue<long>());
        await client.AdminPairingRefuseAsync("p_01");
        Assert.Equal("refuse", Body(log[^1])["decision"]!.GetValue<string>());
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminPairingApproveAsync("p_01", new Approval { Scopes = ["moon.walk"] }));

        Assert.NotEmpty((await client.AdminInvitationsAsync()).Items);
        var made = await client.AdminInvitationCreateAsync(new InvitationCreate
        {
            User = "lea",
            Scopes = ["library"],
            Expires = "2026-12-31T00:00:00Z",
            Devices = 2,
            Note = "Lea's tablet",
        });
        Assert.NotEmpty(made.Link);
        Assert.Equal(1, Body(log[^1])["schema"]!.GetValue<long>());
        await client.AdminInvitationRevokeAsync("i_01");
        Assert.Equal("/api/lantern/v1/admin/invitations/i_01", Path(log[^1]));

        foreach (var change in new Func<InvitationCreate, InvitationCreate>[]
        {
            i => new InvitationCreate { User = i.User, Scopes = [], Expires = i.Expires, Devices = 1 },
            i => new InvitationCreate { User = i.User, Scopes = i.Scopes, Expires = i.Expires, Devices = 0 },
            i => new InvitationCreate { User = i.User, Scopes = i.Scopes, Expires = i.Expires, Devices = 101 },
            i => new InvitationCreate { User = i.User, Scopes = i.Scopes, Expires = string.Empty, Devices = 1 },
            i => new InvitationCreate { User = "x y", Scopes = i.Scopes, Expires = i.Expires, Devices = 1 },
            i => new InvitationCreate { User = i.User, Scopes = i.Scopes, Expires = i.Expires, Devices = 1, Note = new string('n', 121) },
        })
        {
            var good = new InvitationCreate { User = "lea", Scopes = ["library"], Expires = "2026-12-31T00:00:00Z", Devices = 1 };
            await Assert.ThrowsAsync<DocumentException>(() => client.AdminInvitationCreateAsync(change(good)));
        }
    }

    [Fact]
    public async Task RequestsAreFilteredAndDecided()
    {
        var log = new List<TransportRequest>();
        var client = Client(Admin(log));
        Assert.NotEmpty((await client.AdminRequestsAsync(new AdminRequestsOptions { Status = "open", User = "lea", Platform = "switch" })).Items);
        Assert.Equal("status=open&user=lea&platform=switch", Query(log[^1]));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminRequestsAsync(new AdminRequestsOptions { Status = "pending" }));

        await client.AdminRequestDeclineAsync("r_01", "Not for sale");
        Assert.Equal("decline", Body(log[^1])["decision"]!.GetValue<string>());
        Assert.Equal("Not for sale", Body(log[^1])["reason"]!.GetValue<string>());
        await client.AdminRequestDoneAsync("r_01");
        Assert.Equal("done", Body(log[^1])["decision"]!.GetValue<string>());
        Assert.Null(Body(log[^1])["reason"]);
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminRequestDeclineAsync("r_01", string.Empty));
        await Assert.ThrowsAsync<DocumentException>(() => client.AdminRequestDeclineAsync("r_01", new string('x', 513)));

        var count = 0;
        await foreach (var unused in client.AllAdminRequestsAsync())
        {
            count++;
        }

        Assert.NotEqual(0, count);
    }

    [Fact]
    public async Task AForbiddenAnswerIsAProblem()
    {
        var client = Client(Serve(_ => Say.Json(403, Say.Problem(403, "forbidden"))));
        var error = await Assert.ThrowsAsync<ProblemException>(() => client.AdminUsersAsync());
        Assert.Equal(ProblemKind.Forbidden, error.Kind);
    }
}
