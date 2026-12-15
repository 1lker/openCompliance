# Authentication for shared deployments

Optional OIDC sign-in is implemented for shared deployments. The standalone private preview uses operator-issued, expiring access codes.

Use OpenID Connect for shared sign-in and Keycloak as the free, self-hosted reference identity provider. Let an operator configure another compatible issuer. Keep the provider optional in the base Compose preview.

Open Compliance owns workspace membership, reviewer grants, evidence authorization, revocation, exports, and the access audit trail. Link provider identities by verified issuer and subject. Workspace access requires an explicit grant. An email address is display metadata and must never grant access by itself.

An administrator grants access by adding a member, which issues a one-time invitation (decided 14 December 2026). The first identity sign-in that presents the invitation's code, carried in the link the administrator sends, links that identity's issuer and subject to the member. Without the link, a first sign-in whose provider-verified email (`email_verified` true) is the contact email of exactly one member with a live invitation links the same way. Both need the administrator's invitation first, so the email only says which invited member the person is; it never grants access alone. An identity that already belongs to a member is never moved, an invitation works once and lasts seven days, and copying the provider's subject by hand is optional.

The first administrator comes from a one-time setup link (decided 14 December 2026). While no workspace has an operator, the server stores the digest of a new setup code at each start and prints the link on standard error, where only whoever runs the server reads it. Opening the link creates the administrator of the `default` workspace with an invitation of their own; the link then stops working, and setup is never offered again once an operator exists.

Use a server-side authorization-code flow with PKCE, per-request state and nonce, a configured HTTPS origin, exact callback URI, and issuer, audience, lifetime, and signature validation. Keep the code verifier and provider secrets server-side. The app issues its own revocable HttpOnly session after verifying the identity and required assurance policy. Configure and verify required MFA for the reference Keycloak client with password plus OTP or user-verified WebAuthn. Exercise invalid issuer, state, nonce, audience, expiry, and missing assurance with synthetic users before enabling shared access.

The local provider reference and passwordless preview preserve an option for self-hosters without a managed account. Cloudflare Access can serve as an optional edge gate for a private preview. Open Compliance still applies evidence permissions.

## Options checked on 2 December 2026

- Keycloak provides open-source OIDC and configurable OTP and WebAuthn. Hosting and upgrades remain operator responsibilities. Authentik is another compatible provider with a free open-source edition. [Keycloak](https://www.keycloak.org/) · [Keycloak authentication flows](https://www.keycloak.org/docs/latest/server_admin/) · [Authentik](https://goauthentik.io/pricing/)
- Clerk offers 50,000 monthly retained users per app on its free plan. Production MFA and passkeys require a paid plan. [Pricing](https://clerk.com/pricing) · [Sign-in and MFA](https://clerk.com/docs/guides/configure/auth-strategies/sign-up-sign-in-options)
- Supabase offers 50,000 monthly active users on its hosted free plan, with an inactivity pause. Its OAuth 2.1 identity-provider feature is in beta. [Pricing](https://supabase.com/pricing) · [OAuth server](https://supabase.com/docs/guides/auth/oauth-server/getting-started)
- WorkOS User Management lists a free allowance of one million monthly active users. Hosted AuthKit supports required MFA, while enterprise SSO is priced separately. Evaluate the provider setup and assurance claims before adopting it for a managed pilot. [Pricing](https://workos.com/pricing) · [MFA](https://workos.com/docs/authkit/mfa)
- Cloudflare Access offers a free small-team plan for private applications. Integrations must validate its signed assertion at the origin or trusted proxy. [Access plans](https://www.cloudflare.com/sase/products/access/) · [JWT validation](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
