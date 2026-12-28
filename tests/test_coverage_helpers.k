import std;
import kboot_auth from "..";

fn main() {
    var token: u8[>..] = [];
    var digest: u8[>..] = [];
    kboot_auth::pat_generate("ks_pat_", token, digest);
    assert(starts_with(token[..], "ks_pat_") && digest.len == 64);
    assert(kboot_auth::pat_verify(token[..], digest[..]));
    assert(!kboot_auth::pat_verify("", digest[..]));

    var code: u8[>..] = [];
    kboot_auth::oauth_issue_code(code);
    assert(starts_with(code[..], "ksac_") && code.len > 20);
    assert(kboot_auth::scopes_allow("orders:read,orders:*", "orders:write"));
    assert(kboot_auth::scopes_allow("*", "anything"));
    assert(kboot_auth::scopes_allow("orders:read", ""));
    assert(!kboot_auth::scopes_allow("users:read", "orders:read"));
}
