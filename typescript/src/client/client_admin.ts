import { SCHEMA } from "../base.ts";
import type {
  AdminDevice,
  AdminDevices,
  AdminPairing,
  AdminPairings,
  AdminRequests,
  AdminUser,
  AdminUsers,
  Invitation,
  Invitations,
  RatingCap,
  TitleRequest,
} from "../generated/models.ts";
import * as models from "../generated/models.ts";
import { quote } from "../http.ts";
import { type Call, type ListOptions, listing, segment } from "./client_common.ts";
import { ClientRequests } from "./client_requests.ts";

/** Administration (SPEC.md § 5.7, scope admin). */
export abstract class ClientAdmin extends ClientRequests {
  // Administration (SPEC.md § 5.7, scope admin).

  protected _adminUsers(o: ListOptions): Call<AdminUsers> {
    return {
      method: "GET",
      path: "/admin/users",
      what: "accounts",
      query: listing(o.pageSize, o.cursor),
      read: models.readAdminUsers,
    };
  }
  adminUsers(options: ListOptions = {}): Promise<AdminUsers> {
    return this.send(this._adminUsers(options));
  }
  iterAdminUsers(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<AdminUser> {
    return this.pages(
      this._adminUsers(options),
      (p) => p.items,
      (p) => p.next,
    );
  }
  createUser(
    name: string,
    scopes: readonly string[],
    options: { state?: "active" | "frozen" } = {},
  ): Promise<AdminUser> {
    const body: Record<string, unknown> = { schema: SCHEMA, name, scopes: [...scopes] };
    if (options.state !== undefined) body["state"] = options.state;
    return this.send({
      method: "POST",
      path: "/admin/users",
      what: "account",
      body,
      statuses: [201],
      read: models.readAdminUser,
    });
  }
  updateUser(name: string, change: { state?: "active" | "frozen"; scopes?: readonly string[] }): Promise<AdminUser> {
    if (change.state === undefined && change.scopes === undefined)
      throw new RangeError("change the state, the scopes, or both");
    const body: Record<string, unknown> = { schema: SCHEMA };
    if (change.state !== undefined) body["state"] = change.state;
    if (change.scopes !== undefined) body["scopes"] = [...change.scopes];
    return this.send({
      method: "PATCH",
      path: `/admin/users/${segment(name)}`,
      what: "account",
      body,
      read: models.readAdminUser,
    });
  }

  /**
   * Deletes an account (SPEC.md § 5.7), at once and whole: its devices,
   * invitations, waiting pairings, backups, requests and sync data. `confirm`
   * repeats its name, as its user typed it (a slip of the finger deletes
   * nothing); it cannot be undone.
   */
  async deleteUser(name: string, confirm: string): Promise<void> {
    if (confirm !== name) throw new RangeError("confirm repeats the account's name, as typed by the user");
    await this.ensureBase();
    await this.delete(this.v1(`/admin/users/${segment(name)}?confirm=${quote(confirm)}`), "account");
  }

  protected _adminDevices(o: ListOptions & { user?: string }): Call<AdminDevices> {
    return {
      method: "GET",
      path: "/admin/devices",
      what: "devices",
      query: listing(o.pageSize, o.cursor, { user: o.user }),
      read: models.readAdminDevices,
    };
  }
  adminDevices(options: ListOptions & { user?: string } = {}): Promise<AdminDevices> {
    return this.send(this._adminDevices(options));
  }
  iterAdminDevices(options: Omit<ListOptions, "cursor"> & { user?: string } = {}): AsyncGenerator<AdminDevice> {
    return this.pages(
      this._adminDevices(options),
      (p) => p.items,
      (p) => p.next,
    );
  }
  async revokeDevice(deviceId: string): Promise<void> {
    await this.ensureBase();
    await this.delete(this.v1(`/admin/devices/${segment(deviceId)}`), "device");
  }

  protected _adminPairings(o: ListOptions): Call<AdminPairings> {
    return {
      method: "GET",
      path: "/admin/pairings",
      what: "pairings",
      query: listing(o.pageSize, o.cursor),
      read: models.readAdminPairings,
    };
  }
  /** The pairings waiting: show each one's code next to the short fingerprint of the server's key as this app pinned it (L-5.7-5). */
  adminPairings(options: ListOptions = {}): Promise<AdminPairings> {
    return this.send(this._adminPairings(options));
  }
  iterAdminPairings(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<AdminPairing> {
    return this.pages(
      this._adminPairings(options),
      (p) => p.items,
      (p) => p.next,
    );
  }
  protected decide(pairingId: string, body: Record<string, unknown>): Promise<void> {
    return this.send<void>({
      method: "POST",
      path: `/admin/pairings/${segment(pairingId)}`,
      what: "pairing decision",
      body: { schema: SCHEMA, ...body },
      statuses: [],
      emptyStatuses: [204],
      empty: () => undefined,
    });
  }
  approvePairing(
    pairingId: string,
    options: { user?: string; scopes?: readonly string[]; ratingCap?: RatingCap } = {},
  ): Promise<void> {
    const body: Record<string, unknown> = { decision: "approve" };
    if (options.user !== undefined) body["user"] = options.user;
    if (options.scopes !== undefined) body["scopes"] = [...options.scopes];
    if (options.ratingCap !== undefined) body["rating_cap"] = options.ratingCap;
    return this.decide(pairingId, body);
  }
  refusePairing(pairingId: string): Promise<void> {
    return this.decide(pairingId, { decision: "refuse" });
  }

  protected _adminRequests(
    o: ListOptions & { status?: string; user?: string; platform?: string },
  ): Call<AdminRequests> {
    return {
      method: "GET",
      path: "/admin/requests",
      what: "requests",
      query: listing(o.pageSize, o.cursor, { status: o.status, user: o.user, platform: o.platform }),
      read: models.readAdminRequests,
    };
  }
  /** Every account's requests, newest first (SPEC.md § 11), filtered by status, user and platform. */
  adminRequests(
    options: ListOptions & { status?: string; user?: string; platform?: string } = {},
  ): Promise<AdminRequests> {
    return this.send(this._adminRequests(options));
  }
  iterAdminRequests(
    options: Omit<ListOptions, "cursor"> & { status?: string; user?: string; platform?: string } = {},
  ): AsyncGenerator<TitleRequest> {
    return this.pages(
      this._adminRequests(options),
      (p) => p.items,
      (p) => p.next,
    );
  }
  protected decideRequest(requestId: string, body: Record<string, unknown>): Promise<TitleRequest> {
    return this.send<TitleRequest>({
      method: "POST",
      path: `/admin/requests/${segment(requestId)}`,
      what: "request",
      body: { schema: SCHEMA, ...body },
      read: models.readTitleRequest,
    });
  }
  /** Declines an open request, with the words its requester will read (SPEC.md § 11); 409 once decided. */
  declineRequest(requestId: string, reason?: string): Promise<TitleRequest> {
    return this.decideRequest(
      requestId,
      reason === undefined ? { decision: "decline" } : { decision: "decline", reason },
    );
  }
  /** Marks an open request done (SPEC.md § 11); 409 once decided. */
  completeRequest(requestId: string): Promise<TitleRequest> {
    return this.decideRequest(requestId, { decision: "done" });
  }

  protected _adminInvitations(o: ListOptions): Call<Invitations> {
    return {
      method: "GET",
      path: "/admin/invitations",
      what: "invitations",
      query: listing(o.pageSize, o.cursor),
      read: models.readInvitations,
    };
  }
  adminInvitations(options: ListOptions = {}): Promise<Invitations> {
    return this.send(this._adminInvitations(options));
  }
  iterAdminInvitations(options: Omit<ListOptions, "cursor"> = {}): AsyncGenerator<Invitation> {
    return this.pages(
      this._adminInvitations(options),
      (p) => p.items,
      (p) => p.next,
    );
  }
  createInvitation(
    user: string,
    scopes: readonly string[],
    options: { expires: string; devices?: number; ratingCap?: RatingCap; note?: string },
  ): Promise<Invitation> {
    const body: Record<string, unknown> = {
      schema: SCHEMA,
      user,
      scopes: [...scopes],
      expires: options.expires,
      devices: options.devices ?? 1,
    };
    if (options.ratingCap !== undefined) body["rating_cap"] = options.ratingCap;
    if (options.note !== undefined) body["note"] = options.note;
    return this.send({
      method: "POST",
      path: "/admin/invitations",
      what: "invitation",
      body,
      statuses: [201],
      read: models.readInvitation,
    });
  }
  async revokeInvitation(invitationId: string): Promise<void> {
    await this.ensureBase();
    await this.delete(this.v1(`/admin/invitations/${segment(invitationId)}`), "invitation");
  }
}
