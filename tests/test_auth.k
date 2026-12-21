import std;
import kboot_auth from "..";

fn test_sha256_hmac_pbkdf2() {
    // NIST FIPS 180-4 SHA-256 vectors ("", "abc", 448-bit)
    var h0: u8[>..] = [];
    kboot_auth::sha256_hex("", h0);
    assert(h0[..] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    var h: u8[>..] = [];
    kboot_auth::sha256_hex("abc", h);
    assert(h[..] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    var h448: u8[>..] = [];
    kboot_auth::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", h448);
    assert(h448[..] == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    // RFC 4231 HMAC-SHA256 test case 2: key="Jefe", data="what do ya want for nothing?"
    var mac: u8[>..] = [];
    kboot_auth::hmac_sha256_hex("Jefe", "what do ya want for nothing?", mac);
    assert(mac[..] == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    // RFC 6070 / PBKDF2-HMAC-SHA256 vector: pass="password", salt="salt", c=2
    let dk2 = kboot_auth::pbkdf2_sha256_block1("password", "salt", 2);
    var dk2_hex: u8[>..] = [];
    kboot_auth::hex_encode(dk2[..], dk2_hex);
    assert(dk2_hex[..] == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");

    // Password hash + verify
    var ph: u8[>..] = [];
    kboot_auth::password_hash("s3cr3t-kspace!", 1000, ph);
    assert(kboot_auth::password_verify("s3cr3t-kspace!", ph[..]));
    assert(!kboot_auth::password_verify("wrong-pass", ph[..]));
}

fn test_jwt_and_pkce() {
    var tok: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"user_1\",\"email\":\"roy@kense.ai\",\"exp\":2000000000}", "top-secret-key", tok);
    var claims: u8[>..] = [];
    assert(kboot_auth::jwt_verify_hs256(tok[..], "top-secret-key", 1700000000, claims));
    assert(find(claims, "\"email\":\"roy@kense.ai\"") >= 0);

    // Expired token rejected
    var claims2: u8[>..] = [];
    assert(!kboot_auth::jwt_verify_hs256(tok[..], "top-secret-key", 2000000001, claims2));
    // Wrong secret rejected
    assert(!kboot_auth::jwt_verify_hs256(tok[..], "wrong-secret", 1700000000, claims2));
    // alg=none unsigned token rejected
    assert(!kboot_auth::jwt_verify_hs256("eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.", "top-secret-key", 1700000000, claims2));
    // Future nbf rejected
    var tok_nbf: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"nbf\":1800000000,\"exp\":2000000000}", "top-secret-key", tok_nbf);
    assert(!kboot_auth::jwt_verify_hs256(tok_nbf[..], "top-secret-key", 1700000000, claims2));
    assert(kboot_auth::jwt_verify_hs256(tok_nbf[..], "top-secret-key", 1800000001, claims2));

    // Enterprise strict JWT (iss + aud + clock-skew leeway) & zero-downtime secret rotation
    var tok_strict: u8[>..] = [];
    kboot_auth::jwt_sign_hs256(
        "{\"sub\":\"u9\",\"iss\":\"kense-auth\",\"aud\":\"kboot-api\",\"nbf\":1700000010,\"exp\":1700000100}",
        "old-secret-v1", tok_strict);
    var sc: u8[>..] = [];
    assert(kboot_auth::jwt_verify_hs256_strict(tok_strict[..], "old-secret-v1", 1700000005, "kense-auth", "kboot-api", 10, sc));
    assert(!kboot_auth::jwt_verify_hs256_strict(tok_strict[..], "old-secret-v1", 1700000050, "wrong-iss", "kboot-api", 10, sc));
    assert(!kboot_auth::jwt_verify_hs256_strict(tok_strict[..], "old-secret-v1", 1700000050, "kense-auth", "wrong-aud", 10, sc));
    var rot_claims: u8[>..] = [];
    assert(kboot_auth::jwt_verify_hs256_rotated(tok_strict[..], "new-secret-v2", "old-secret-v1", 1700000050, rot_claims));
    assert(!kboot_auth::jwt_verify_hs256_rotated(tok_strict[..], "new-secret-v2", "other-secret", 1700000050, rot_claims));

    // Empty secret rejected
    assert(!kboot_auth::jwt_verify_hs256(tok[..], "", 1700000000, claims2));
    // Escaped claim key bypass rejected ({"\u0065xp": 1})
    var tok_esc: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"\\u0065xp\":1}", "top-secret-key", tok_esc);
    assert(!kboot_auth::jwt_verify_hs256(tok_esc[..], "top-secret-key", 1700000000, claims2));
    // Strict mode: rejects missing exp, supports array aud
    var tok_no_exp: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"iss\":\"kense-auth\",\"aud\":\"kboot-api\"}", "old-secret-v1", tok_no_exp);
    assert(!kboot_auth::jwt_verify_hs256_strict(tok_no_exp[..], "old-secret-v1", 1700000050, "kense-auth", "kboot-api", 10, sc));
    var tok_arr_aud: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"iss\":\"kense-auth\",\"aud\":[\"web\",\"kboot-api\"],\"exp\":1700000100}", "old-secret-v1", tok_arr_aud);
    assert(kboot_auth::jwt_verify_hs256_strict(tok_arr_aud[..], "old-secret-v1", 1700000050, "kense-auth", "kboot-api", 10, sc));

    // Multi-key JWT rotation ring (`kid` dispatch + revocation)
    var ring = kboot_auth::JwtKeyRing { .. };
    assert(kboot_auth::keyring_add(ring, "k-2026-q3", "secret-q3"));
    assert(kboot_auth::keyring_add(ring, "k-2026-q4", "secret-q4"));
    var ktok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_hs256_kid(
        "{\"sub\":\"svc_1\",\"iss\":\"kense-idp\",\"aud\":[\"kboot\"],\"exp\":1800000000}",
        "k-2026-q4", "secret-q4", ktok));
    var got_kid: u8[>..] = [];
    assert(kboot_auth::jwt_extract_kid(ktok[..], got_kid) && got_kid[..] == "k-2026-q4");
    var kpay: u8[>..] = [];
    assert(kboot_auth::jwt_verify_hs256_keyring(ktok[..], ring, 1700000000, "kense-idp", "kboot", 5, kpay));
    assert(find(kpay[..], "\"sub\":\"svc_1\"") >= 0);
    assert(kboot_auth::keyring_revoke(ring, "k-2026-q4"));
    assert(!kboot_auth::jwt_verify_hs256_keyring(ktok[..], ring, 1700000000, "kense-idp", "kboot", 5, kpay));
    // Reject overlong kid/secret without silent truncation + overflow-safe I64_MIN nbf leeway + fail-closed role_at_least
    assert(!kboot_auth::keyring_add(ring, "01234567890123456789012345678901234567890123456789012345678901234", "sec"));
    var tok_min_nbf: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"nbf\":-9223372036854775808,\"exp\":1800000000}", "sec-min", tok_min_nbf);
    assert(kboot_auth::jwt_verify_hs256_strict(tok_min_nbf[..], "sec-min", 1700000000, "", "", 60, sc));
    assert(!kboot_auth::role_at_least("owner", "Admin"));
    assert(!kboot_auth::role_at_least("viewer", "superadmin"));
    assert(!kboot_auth::role_at_least("", ""));
    assert(kboot_auth::role_at_least("admin", "member"));

    // Signed URL parameter pollution bypass rejected
    var polluted_url: u8[>..] = [];
    kboot_auth::signed_url_create("/dl?expires=9999999999&id=1", 1000, "url-sec", polluted_url);
    assert(kboot_auth::signed_url_verify(polluted_url[..], 900, "url-sec"));
    assert(!kboot_auth::signed_url_verify(polluted_url[..], 1500, "url-sec"));

    // CSRF cross-session colon delimiter forgery rejected
    var csrf_tok: u8[>..] = [];
    kboot_auth::csrf_generate("A:B", "csrf-sec", csrf_tok);
    assert(kboot_auth::csrf_verify("A:B", csrf_tok[..], "csrf-sec"));
    var forged_csrf: u8[>..] = [];
    format(forged_csrf, "B:", csrf_tok[..]);
    assert(!kboot_auth::csrf_verify("A", forged_csrf[..], "csrf-sec"));

    // Enterprise hash-only API key generation & constant-time verification
    var raw_key: u8[>..] = [];
    var key_hash: u8[>..] = [];
    kboot_auth::api_key_generate("kb_live", raw_key, key_hash);
    assert(starts_with(raw_key[..], "kb_live_") && key_hash.len == 64);
    assert(kboot_auth::api_key_verify(raw_key[..], key_hash[..]));
    assert(!kboot_auth::api_key_verify("kb_live_tampered_key", key_hash[..]));

    // PKCE S256
    var chal: u8[>..] = [];
    kboot_auth::pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", chal);
    assert(chal[..] == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert(kboot_auth::pkce_verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", chal[..]));

    // Pass-3 regressions: reject RFC 7515 'crit' header, '=' padded JWT segments, and non-unreserved PKCE verifiers
    var crit_hdr_b64: u8[>..] = [];
    kboot_auth::base64url_encode("{\"alg\":\"HS256\",\"crit\":[\"b64\"],\"b64\":false}", crit_hdr_b64);
    var crit_pay_b64: u8[>..] = [];
    kboot_auth::base64url_encode("{\"sub\":\"u1\"}", crit_pay_b64);
    var crit_in: u8[>..] = [];
    format(crit_in, crit_hdr_b64[..], ".", crit_pay_b64[..]);
    let crit_mac = kboot_auth::hmac_sha256("super-secret", crit_in[..]);
    var crit_sig: u8[>..] = [];
    kboot_auth::base64url_encode(crit_mac[..], crit_sig);
    var crit_jwt: u8[>..] = [];
    format(crit_jwt, crit_in[..], ".", crit_sig[..]);
    var crit_out: u8[>..] = [];
    assert(!kboot_auth::jwt_verify_hs256(crit_jwt[..], "super-secret", 0, crit_out));

    // '=' padded JWT segment rejected
    var pad_in: u8[>..] = [];
    format(pad_in, "eyJhbGciOiJIUzI1NiJ9==.", crit_pay_b64[..]);
    let pad_mac = kboot_auth::hmac_sha256("super-secret", pad_in[..]);
    var pad_sig: u8[>..] = [];
    kboot_auth::base64url_encode(pad_mac[..], pad_sig);
    var pad_jwt: u8[>..] = [];
    format(pad_jwt, pad_in[..], ".", pad_sig[..]);
    assert(!kboot_auth::jwt_verify_hs256(pad_jwt[..], "super-secret", 0, crit_out));

    // PKCE verifier with CRLF / spaces rejected even if challenge matches
    let bad_pkce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    var bad_chal: u8[>..] = [];
    kboot_auth::pkce_s256_challenge(bad_pkce, bad_chal);
    assert(!kboot_auth::oauth_verify_pkce_exchange(bad_pkce, bad_chal[..], "S256"));

    // Pass-4 regressions: HMAC domain separation (cookie cannot forge JWT or CSRF), negative now_sec, signed_url fragment rejection
    var forged_jwt_cookie: u8[>..] = [];
    var forged_pay_b64: u8[>..] = [];
    kboot_auth::base64url_encode("{\"sub\":\"admin\",\"exp\":9999999999}", forged_pay_b64);
    var fake_jwt_in: u8[>..] = [];
    format(fake_jwt_in, kboot_auth::JWT_HS256_STD_HDR, ".", forged_pay_b64[..]);
    kboot_auth::cookie_sign(fake_jwt_in[..], "super-secret", forged_jwt_cookie);
    var forged_out: u8[>..] = [];
    assert(!kboot_auth::jwt_verify_hs256(forged_jwt_cookie[..], "super-secret", 1700000000, forged_out));
    // Valid JWT must also not pass cookie_verify
    var real_jwt: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"exp\":100}", "super-secret", real_jwt);
    assert(!kboot_auth::cookie_verify(real_jwt[..], "super-secret", forged_out));
    // Negative now_sec rejected in jwt_verify_hs256
    assert(!kboot_auth::jwt_verify_hs256(real_jwt[..], "super-secret", -1, forged_out));
    // Fragment rejected in signed_url_create / signed_url_verify
    var bad_surl: u8[>..] = [];
    kboot_auth::signed_url_create("/dl#top", 1800000000, "super-secret", bad_surl);
    assert(bad_surl.len == 0);
    assert(!kboot_auth::signed_url_verify("/dl#top?expires=1800000000&signature=0000000000000000000000000000000000000000000000000000000000000000", 1700000000, "super-secret"));

    // Pairing code & token masking
    var code: u8[>..] = [];
    kboot_auth::generate_pairing_code(code);
    assert(code.len == 9 && code[4] == '-');
    var masked: u8[>..] = [];
    kboot_auth::mask_secret("ks_1234567890abcdef", masked);
    assert(masked[..] == "ks_1...cdef");
}

fn test_access_policy_gate() {
    let owner = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "alice@kense.ai", role: "owner", workspace_id: "ws_1", .. };
    let bob = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "bob@kense.ai", role: "member", workspace_id: "ws_1", .. };
    let alice_bot = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Agent, agent_name: "claude-a", owner_email: "alice@kense.ai", workspace_id: "ws_1", .. };
    let bob_bot = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Agent, agent_name: "codex-b", owner_email: "bob@kense.ai", workspace_id: "ws_1", .. };
    let other_ws_user = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "eve@other.ai", role: "owner", workspace_id: "ws_2", .. };
    let empty_human = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "", role: "viewer", workspace_id: "ws_1", .. };

    let priv_doc = kboot_auth::ResourceAcl { owner_kind: "human", owner_id: "alice@kense.ai", owner_email: "alice@kense.ai", visibility: "private", workspace_id: "ws_1" };
    let pub_doc = kboot_auth::ResourceAcl { owner_kind: "human", owner_id: "alice@kense.ai", owner_email: "alice@kense.ai", visibility: "public", workspace_id: "ws_1" };
    let grants: kboot_auth::GrantEntry[2] = [
        kboot_auth::GrantEntry { grantee_kind: "human", grantee_id: "bob@kense.ai", can_read: true, can_act: false, can_share: false },
        kboot_auth::GrantEntry { grantee_kind: "human", grantee_id: "", can_read: true, can_act: true, can_share: false },
    ];

    assert(kboot_auth::can_access(owner, priv_doc, grants[..], kboot_auth::Right.Act));
    assert(kboot_auth::can_access(owner, priv_doc, grants[..], kboot_auth::Right.Admin));
    assert(kboot_auth::can_access(alice_bot, priv_doc, grants[..], kboot_auth::Right.Act)); // inherits owner
    assert(!kboot_auth::can_access(alice_bot, priv_doc, grants[..], kboot_auth::Right.Admin)); // agent cannot inherit Admin
    assert(kboot_auth::can_access(bob, priv_doc, grants[..], kboot_auth::Right.Read));
    assert(!kboot_auth::can_access(bob, priv_doc, grants[..], kboot_auth::Right.Act));
    assert(kboot_auth::can_access(bob_bot, priv_doc, grants[..], kboot_auth::Right.Read)); // inherits bob's read grant
    assert(!kboot_auth::can_access(bob_bot, priv_doc, grants[..], kboot_auth::Right.Act));
    // Cross-workspace & empty-ID bypass blocked
    assert(!kboot_auth::can_access(other_ws_user, pub_doc, grants[..], kboot_auth::Right.Read));
    assert(!kboot_auth::can_access(empty_human, priv_doc, grants[..], kboot_auth::Right.Read));

    // Wave-1 coverage: hex_decode (upper/lower/invalid), long HMAC key (>64B), multi-block SHA-256,
    // JWT bad header/claims/sig, keyring overwrite & invalid kid, short mask_secret, empty agent_name
    var hex_out: u8[>..] = [];
    assert(kboot_auth::hex_decode("4A6f686E", hex_out) && hex_out[..] == "John");
    assert(!kboot_auth::hex_decode("4A6", hex_out));
    assert(!kboot_auth::hex_decode("4G", hex_out));

    let long_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let long_mac = kboot_auth::hmac_sha256(long_key, "payload");
    assert(long_mac.len == 32);
    var st = kboot_auth::Sha256 { .. };
    kboot_auth::sha256_update(st, "0123456789abcdef0123456789abcdef");
    kboot_auth::sha256_update(st, "0123456789abcdef0123456789abcdef0123456789");
    let st_dig = kboot_auth::sha256_final(st);
    assert(st_dig == kboot_auth::sha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"));

    var b64_pad: u8[>..] = [];
    assert(kboot_auth::base64url_decode("YQ==", b64_pad) && b64_pad[..] == "a");

    var bad_hdr_tok: u8[>..] = [];
    kboot_auth::base64url_encode("{\"alg\":\"RS256\"}", bad_hdr_tok);
    bad_hdr_tok.push('.');
    kboot_auth::base64url_encode("{\"sub\":\"u1\"}", bad_hdr_tok);
    let bh_mac = kboot_auth::hmac_sha256("sec", bad_hdr_tok[..]);
    bad_hdr_tok.push('.');
    kboot_auth::base64url_encode(bh_mac[..], bad_hdr_tok);
    var bad_pay: u8[>..] = [];
    assert(!kboot_auth::jwt_verify_hs256(bad_hdr_tok[..], "sec", 100, bad_pay));

    var bad_clm_tok: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"exp\":\"notnum\"}", "sec", bad_clm_tok);
    assert(!kboot_auth::jwt_verify_hs256(bad_clm_tok[..], "sec", 100, bad_pay));

    var good_tok: u8[>..] = [];
    kboot_auth::jwt_sign_hs256("{\"sub\":\"u1\",\"exp\":9999999999}", "sec", good_tok);
    good_tok[good_tok.len - 1] = if good_tok[good_tok.len - 1] == 'A' { 'B' } else { 'A' };
    assert(!kboot_auth::jwt_verify_hs256(good_tok[..], "sec", 100, bad_pay));

    var kr = kboot_auth::JwtKeyRing { .. };
    assert(kboot_auth::keyring_add(kr, "k1", "secret-1"));
    var old_tok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_hs256_kid("{\"sub\":\"u1\",\"exp\":999}", "k1", "secret-1", old_tok));
    var kpay: u8[>..] = [];
    assert(kboot_auth::jwt_verify_hs256_keyring(old_tok[..], kr, 100, "", "", 0, kpay));
    assert(kboot_auth::keyring_add(kr, "k1", "secret-1-rotated"));
    // Pass-5 regression: rotating kid evicts old secret from HMAC cache and rejects old token
    assert(!kboot_auth::jwt_verify_hs256_keyring(old_tok[..], kr, 100, "", "", 0, kpay));
    var ktok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_hs256_kid("{\"sub\":\"u1\",\"exp\":999}", "k1", "secret-1-rotated", ktok));
    assert(kboot_auth::jwt_verify_hs256_keyring(ktok[..], kr, 100, "", "", 0, kpay));
    var surl: u8[>..] = [];
    kboot_auth::signed_url_create("/dl/f.bin", 500, "url-sec", surl);
    assert(!kboot_auth::signed_url_verify(surl[..], -1, "url-sec"));
    assert(kboot_auth::signed_url_verify(surl[..], 100, "url-sec"));
    assert(!kboot_auth::jwt_verify_hs256_keyring("not.a.jwt", kr, 100, "", "", 0, kpay));
    var kr_bad: u8[>..] = [];
    kboot_auth::base64url_encode("{\"alg\":\"HS256\",\"kid\":123}", kr_bad);
    kr_bad.append(".e30.AAAA");
    assert(!kboot_auth::jwt_verify_hs256_keyring(kr_bad[..], kr, 100, "", "", 0, kpay));
    var kr_dup: u8[>..] = [];
    kboot_auth::base64url_encode("{\"alg\":\"HS256\",\"k\\u0069d\":\"k1\"}", kr_dup);
    kr_dup.append(".e30.AAAA");
    assert(!kboot_auth::jwt_verify_hs256_keyring(kr_dup[..], kr, 100, "", "", 0, kpay));

    var short_mask: u8[>..] = [];
    kboot_auth::mask_secret("abc", short_mask);
    assert(short_mask[..] == "****");

    let empty_agent = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Agent, agent_name: "", .. };
    var ag_grants: kboot_auth::GrantEntry[1] = [kboot_auth::GrantEntry {
        grantee_kind: "agent",
        grantee_id: "",
        can_read: true,
        ..
    }];
    assert(!kboot_auth::can_access(empty_agent, priv_doc, ag_grants[..], kboot_auth::Right.Read));

    // Fluent UFCS JwtKeyRing & Principal authorization chaining
    var fkr = kboot_auth::JwtKeyRing { .. };
    fkr.add("fk1", "fsecret-1").add("fk2", "fsecret-2").revoke("fk1");
    var ftok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_hs256_kid("{\"sub\":\"u2\",\"exp\":999}", "fk2", "fsecret-2", ftok));
    var fpay: u8[>..] = [];
    assert(fkr.verify_hs256(ftok[..], 100, "", "", 0, fpay));

    let adm = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "adm@k.dev", role: "admin", workspace_id: "ws1", .. };
    let res_acl = kboot_auth::ResourceAcl { owner_kind: "human", owner_id: "adm@k.dev", workspace_id: "ws1", .. };
    let no_grants: kboot_auth::GrantEntry[0] = [];
    assert(adm.has_role("member") && adm.can_read(res_acl, no_grants[..]) && adm.can_act(res_acl, no_grants[..]) && adm.can_share(res_acl, no_grants[..]) && adm.can_admin(res_acl, no_grants[..]));
    assert(adm.authorize(res_acl, no_grants[..], kboot_auth::Right.Admin).is_ok());
    assert(empty_agent.authorize(res_acl, no_grants[..], kboot_auth::Right.Read).is_err());
}

fn test_es256_jwks_and_project_policy_gate() {
    var priv1: u8[32] = [0; 32];
    var pub1: u8[65] = [0; 65];
    assert(kboot_auth::es256_keygen(priv1[..], pub1[..]));

    var priv2: u8[32] = [0; 32];
    var pub2: u8[65] = [0; 65];
    assert(kboot_auth::es256_keygen(priv2[..], pub2[..]));

    var tok: u8[>..] = [];
    let claims = "{\"sub\":\"usr_1\",\"iss\":\"https://auth.kense.local\",\"aud\":\"kense-api\",\"exp\":2000,\"nbf\":100}";
    assert(kboot_auth::jwt_sign_es256("ec-k1", claims, priv1[..], tok));

    // Direct ES256 verification
    var out_pay: u8[>..] = [];
    assert(kboot_auth::jwt_verify_es256(tok[..], pub1[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(find(out_pay, "\"sub\":\"usr_1\"") >= 0);
    // Wrong key, expired time, wrong audience, and tampered token MUST fail
    assert(!kboot_auth::jwt_verify_es256(tok[..], pub2[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(!kboot_auth::jwt_verify_es256(tok[..], pub1[..], 2500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(!kboot_auth::jwt_verify_es256(tok[..], pub1[..], 500, "https://auth.kense.local", "wrong-aud", 0, out_pay));
    var hs_tok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_hs256_kid(claims, "ec-k1", "some-secret", hs_tok));
    assert(!kboot_auth::jwt_verify_es256(hs_tok[..], pub1[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));

    // RFC 7517 JWKS export -> reload roundtrip -> verify -> revoke
    var pub_ring = kboot_auth::JwksKeyRing { .. };
    assert(kboot_auth::jwks_add_es256(pub_ring, "ec-k1", pub1[..]));
    assert(kboot_auth::jwks_add_es256(pub_ring, "ec-k2", pub2[..]));
    var jwks_json: u8[>..] = [];
    kboot_auth::jwks_export_json(pub_ring, jwks_json);
    assert(find(jwks_json, "\"crv\":\"P-256\"") >= 0 && find(jwks_json, "\"kid\":\"ec-k1\"") >= 0);

    var loaded_ring = kboot_auth::JwksKeyRing { .. };
    assert(kboot_auth::jwks_load_json(loaded_ring, jwks_json[..]) == 2);
    out_pay.clear();
    assert(kboot_auth::jwt_verify_es256_jwks(tok[..], loaded_ring, 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(kboot_auth::jwks_revoke(loaded_ring, "ec-k1"));
    assert(!kboot_auth::jwt_verify_es256_jwks(tok[..], loaded_ring, 500, "https://auth.kense.local", "kense-api", 0, out_pay));

    // Ed25519 (EdDSA / RFC 8037) + multi-alg JWKS + sticky revocation + TTL freshness!
    var ed_seed1: u8[32] = [0; 32];
    var ed_pub1: u8[32] = [0; 32];
    assert(kboot_auth::ed25519_keygen(ed_seed1[..], ed_pub1[..]));
    var ed_seed2: u8[32] = [0; 32];
    var ed_pub2: u8[32] = [0; 32];
    assert(kboot_auth::ed25519_keygen(ed_seed2[..], ed_pub2[..]));

    var ed_tok: u8[>..] = [];
    assert(kboot_auth::jwt_sign_eddsa("ed-k1", claims, ed_seed1[..], ed_tok));
    out_pay.clear();
    assert(kboot_auth::jwt_verify_eddsa(ed_tok[..], ed_pub1[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(find(out_pay, "\"sub\":\"usr_1\"") >= 0);
    // Reject wrong key, alg confusion (ES256 token vs EdDSA), expired
    assert(!kboot_auth::jwt_verify_eddsa(ed_tok[..], ed_pub2[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(!kboot_auth::jwt_verify_eddsa(tok[..], ed_pub1[..], 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(!kboot_auth::jwt_verify_eddsa(ed_tok[..], ed_pub1[..], 2500, "https://auth.kense.local", "kense-api", 0, out_pay));

    var multi_ring = kboot_auth::JwksKeyRing { .. };
    assert(kboot_auth::jwks_add_es256(multi_ring, "ec-k1", pub1[..]));
    assert(kboot_auth::jwks_add_ed25519(multi_ring, "ed-k1", ed_pub1[..]));
    var multi_json: u8[>..] = [];
    kboot_auth::jwks_export_json(multi_ring, multi_json);
    assert(find(multi_json, "\"kty\":\"OKP\",\"crv\":\"Ed25519\"") >= 0 && find(multi_json, "\"kty\":\"EC\",\"crv\":\"P-256\"") >= 0);

    var synced_ring = kboot_auth::JwksKeyRing { .. };
    assert(kboot_auth::jwks_refresh_json(synced_ring, multi_json[..], 400000, 300000) == 2);
    assert(kboot_auth::jwks_is_fresh(synced_ring, 500000));
    assert(!kboot_auth::jwks_is_fresh(synced_ring, 800000));
    out_pay.clear();
    assert(kboot_auth::jwt_verify_jwks(ed_tok[..], synced_ring, 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    out_pay.clear();
    assert(kboot_auth::jwt_verify_jwks(tok[..], synced_ring, 500, "https://auth.kense.local", "kense-api", 0, out_pay));
    // Stale TTL rejects verification until refreshed
    assert(!kboot_auth::jwt_verify_jwks(ed_tok[..], synced_ring, 900, "https://auth.kense.local", "kense-api", 0, out_pay));
    // Sticky revocation: replaying stale snapshot MUST NOT resurrect revoked key!
    assert(kboot_auth::jwks_revoke(synced_ring, "ed-k1"));
    assert(kboot_auth::jwks_refresh_json(synced_ring, multi_json[..], 900000, 300000) == 1);
    assert(!kboot_auth::jwt_verify_jwks(ed_tok[..], synced_ring, 950, "https://auth.kense.local", "kense-api", 0, out_pay));
    assert(kboot_auth::jwt_verify_jwks(tok[..], synced_ring, 950, "https://auth.kense.local", "kense-api", 0, out_pay));

    // Epoch-fenced Kense OS ProjectPolicyGate (orgA/app vs orgB/app isolation + revocation)
    var gate = kboot_auth::ProjectPolicyGate { .. };
    assert(kboot_auth::policy_gate_grant(gate, "orgA", "app", "alice", kboot_auth::Right.Act));
    assert(kboot_auth::policy_gate_grant(gate, "orgB", "app", "bob", kboot_auth::Right.Admin));

    let sc_a = kboot_ddd::project_scope_new("orgA", "app", "alice", 1);
    let sc_cross = kboot_ddd::project_scope_new("orgB", "app", "alice", 1);
    assert(kboot_auth::policy_gate_authorize(gate, sc_a, kboot_auth::Right.Act).is_ok());
    assert(kboot_auth::policy_gate_authorize(gate, sc_a, kboot_auth::Right.Admin).http_status() == 403);
    assert(kboot_auth::policy_gate_authorize(gate, sc_cross, kboot_auth::Right.Read).http_status() == 403);

    // Revoking alice bumps policy_epoch -> stale tabs (epoch=1) immediately rejected!
    assert(kboot_auth::policy_gate_revoke(gate, "orgA", "app", "alice") == 1);
    assert(gate.policy_epoch == 2);
    assert(kboot_auth::policy_gate_authorize(gate, sc_a, kboot_auth::Right.Read).http_status() == 409);
    let sc_a_new = kboot_ddd::project_scope_new("orgA", "app", "alice", 2);
    assert(kboot_auth::policy_gate_authorize(gate, sc_a_new, kboot_auth::Right.Read).http_status() == 403);

    // P2: KVault OPS-01 ServiceCredentialRing (dual-key grace window, CAS, no truncation, no reuse)
    var cring = kboot_auth::cred_ring_init("kbill.meter", "k1", "secret-v1-alpha", 10000);
    var mkid: u8[>..] = [];
    assert(kboot_auth::cred_ring_verify(cring, "secret-v1-alpha", 1000, mkid) && mkid[..] == "k1");
    // Stale CAS version rejected; grace truncation rejected; same key reuse rejected
    assert(kboot_auth::cred_ring_rotate(cring, 99, "k2", "secret-v2-beta", 10000, 2000) == kboot_auth::CRED_ROT_CAS_CONFLICT);
    assert(kboot_auth::cred_ring_rotate(cring, 1, "k2", "secret-v2-beta", 500, 2000) == kboot_auth::CRED_ROT_GRACE_TRUNCATED);
    assert(kboot_auth::cred_ring_rotate(cring, 1, "k2", "secret-v1-alpha", 10000, 2000) == kboot_auth::CRED_ROT_KEY_REUSED);
    // Valid rotation to k2 with 10s grace window [2000, 12000)
    assert(kboot_auth::cred_ring_rotate(cring, 1, "k2", "secret-v2-beta", 10000, 2000) == kboot_auth::CRED_ROT_OK);
    // Both k1 and k2 valid during grace window
    assert(kboot_auth::cred_ring_verify(cring, "secret-v1-alpha", 5000, mkid) && mkid[..] == "k1");
    assert(kboot_auth::cred_ring_verify(cring, "secret-v2-beta", 5000, mkid) && mkid[..] == "k2");
    // Once grace expires at 12000, k1 immediately rejected while k2 stays valid!
    assert(!kboot_auth::cred_ring_verify(cring, "secret-v1-alpha", 12000, mkid));
    assert(kboot_auth::cred_ring_verify(cring, "secret-v2-beta", 12000, mkid) && mkid[..] == "k2");
    // Rotating back to historical retired key k1 MUST be rejected!
    assert(kboot_auth::cred_ring_rotate(cring, 2, "k3", "secret-v1-alpha", 10000, 13000) == kboot_auth::CRED_ROT_KEY_REUSED);

    // RFC 9106 Argon2id PHC hashing & zero-downtime PBKDF2 -> Argon2id auto-upgrade verifier
    var phc: u8[>..] = [];
    assert(kboot_auth::password_hash_argon2id("correct-horse-battery", phc, 128, 1, 1));
    assert(starts_with(phc[..], "$argon2id$v=19$m=128,t=1,p=1$"));
    assert(kboot_auth::password_verify_argon2id("correct-horse-battery", phc[..]));
    assert(!kboot_auth::password_verify_argon2id("wrong-password", phc[..]));
    assert(kboot_auth::password_verify_auto("correct-horse-battery", phc[..]));
    assert(!kboot_auth::password_needs_rehash(phc[..]));

    var legacy: u8[>..] = [];
    kboot_auth::password_hash("legacy-secret", 200, legacy);
    assert(kboot_auth::password_verify_auto("legacy-secret", legacy[..]));
    assert(!kboot_auth::password_verify_auto("wrong", legacy[..]));
    assert(kboot_auth::password_needs_rehash(legacy[..]));
    assert(!kboot_auth::password_verify_auto("x", "$unknown$abc"));

    // RFC 6238 TOTP MFA + Monotonic Step Replay Fencing + Single-Use Recovery Codes
    // Official RFC 6238 SHA-1 test vector: secret="12345678901234567890", T=59s -> 287082 (6-digit)
    var rfc_code: u8[>..] = [];
    assert(kboot_auth::totp_code("12345678901234567890", 59, rfc_code, 6, 30));
    assert(rfc_code[..] == "287082");

    var raw_sec: u8[>..] = [];
    var b32_sec: u8[>..] = [];
    assert(kboot_auth::totp_generate_secret(raw_sec, b32_sec, 20));
    assert(raw_sec.len == 20 && b32_sec.len == 32);

    var uri: u8[>..] = [];
    assert(kboot_auth::totp_provisioning_uri("KenseOS", "alice@kense.ai", raw_sec[..], uri));
    assert(starts_with(uri[..], "otpauth://totp/KenseOS:alice%40kense.ai?secret="));

    var c_t0: u8[>..] = [];
    var c_t1: u8[>..] = [];
    assert(kboot_auth::totp_code(raw_sec[..], 1700000010, c_t0)); // step 56666667
    assert(kboot_auth::totp_code(raw_sec[..], 1700000040, c_t1)); // step 56666668
    var last_step: i64 = -1;
    // First verification succeeds and advances last_step
    assert(kboot_auth::totp_verify_fenced(raw_sec[..], c_t0[..], 1700000010, last_step));
    assert(last_step == 1700000010 / 30);
    // Replay of SAME code within same 30s window MUST be rejected!
    assert(!kboot_auth::totp_verify_fenced(raw_sec[..], c_t0[..], 1700000015, last_step));
    // Replay of SAME code inside skew window at t1 MUST ALSO be rejected!
    assert(!kboot_auth::totp_verify_fenced(raw_sec[..], c_t0[..], 1700000040, last_step));
    // Next step code succeeds and advances last_step monotonically
    assert(kboot_auth::totp_verify_fenced(raw_sec[..], c_t1[..], 1700000040, last_step));
    assert(last_step == 1700000040 / 30);
    // Wrong code rejected without mutating last_step
    assert(!kboot_auth::totp_verify_fenced(raw_sec[..], "000000", 1700000070, last_step));
    assert(last_step == 1700000040 / 30);

    // Single-use recovery codes (SHA-256 hashed + bitmask consumed)
    var plains: u8[..15][>..<] = [];
    var rhashes: u8[..64][>..<] = [];
    assert(kboot_auth::recovery_codes_generate(8, plains, rhashes));
    assert(plains.len == 8 && rhashes.len == 8 && plains[0][..].len == 9 && plains[0][4] == '-');
    var used_mask: u64 = 0;
    assert(kboot_auth::recovery_code_consume(plains[3][..], rhashes, used_mask));
    // Replaying same recovery code MUST fail!
    assert(!kboot_auth::recovery_code_consume(plains[3][..], rhashes, used_mask));
    // Another unused code succeeds; bogus code fails
    assert(kboot_auth::recovery_code_consume(plains[0][..], rhashes, used_mask));
    assert(!kboot_auth::recovery_code_consume("ZZZZ-ZZZZ", rhashes, used_mask));
    assert(used_mask == 9);
}

fn main() {
    test_sha256_hmac_pbkdf2();
    test_jwt_and_pkce();
    test_access_policy_gate();
    test_es256_jwks_and_project_policy_gate();
    print("kboot_auth tests passed");
}
