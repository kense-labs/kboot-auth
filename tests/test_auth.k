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

    // PKCE S256
    var chal: u8[>..] = [];
    kboot_auth::pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", chal);
    assert(chal[..] == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    assert(kboot_auth::pkce_verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", chal[..]));

    // Pairing code & token masking
    var code: u8[>..] = [];
    kboot_auth::generate_pairing_code(code);
    assert(code.len == 9 && code[4] == '-');
    var masked: u8[>..] = [];
    kboot_auth::mask_secret("ks_1234567890abcdef", masked);
    assert(masked[..] == "ks_1...cdef");
}

fn test_access_policy_gate() {
    let owner = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "alice@kense.ai", role: "owner", .. };
    let bob = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Human, email: "bob@kense.ai", role: "member", .. };
    let alice_bot = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Agent, agent_name: "claude-a", owner_email: "alice@kense.ai", .. };
    let bob_bot = kboot_auth::Principal { kind: kboot_auth::PrincipalKind.Agent, agent_name: "codex-b", owner_email: "bob@kense.ai", .. };

    let priv_doc = kboot_auth::ResourceAcl { owner_kind: "human", owner_id: "alice@kense.ai", owner_email: "alice@kense.ai", visibility: "private" };
    let grants: kboot_auth::GrantEntry[1] = [
        kboot_auth::GrantEntry { grantee_kind: "human", grantee_id: "bob@kense.ai", can_read: true, can_act: false, can_share: false },
    ];

    assert(kboot_auth::can_access(owner, priv_doc, grants[..], kboot_auth::Right.Act));
    assert(kboot_auth::can_access(alice_bot, priv_doc, grants[..], kboot_auth::Right.Act)); // inherits owner
    assert(kboot_auth::can_access(bob, priv_doc, grants[..], kboot_auth::Right.Read));
    assert(!kboot_auth::can_access(bob, priv_doc, grants[..], kboot_auth::Right.Act));
    assert(kboot_auth::can_access(bob_bot, priv_doc, grants[..], kboot_auth::Right.Read)); // inherits bob's read grant
    assert(!kboot_auth::can_access(bob_bot, priv_doc, grants[..], kboot_auth::Right.Act));
}

fn main() {
    test_sha256_hmac_pbkdf2();
    test_jwt_and_pkce();
    test_access_policy_gate();
    print("kboot_auth tests passed");
}
