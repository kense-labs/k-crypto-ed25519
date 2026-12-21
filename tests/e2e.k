import std;
import crypto_ed25519 from "..";

fn main() {
    let key: u8[32] = [215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243, 218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26]; let sig: u8[64] = [229, 86, 67, 0, 195, 96, 172, 114, 144, 134, 226, 204, 128, 110, 130, 138, 132, 135, 127, 30, 184, 229, 217, 116, 216, 115, 224, 101, 34, 73, 1, 85, 95, 184, 130, 21, 144, 163, 59, 172, 198, 30, 57, 112, 28, 249, 180, 107, 210, 91, 245, 240, 89, 91, 190, 36, 101, 81, 65, 67, 142, 122, 16, 11];

    assert(crypto_ed25519::verify_signature(key, "", sig) && !crypto_ed25519::verify_signature(key, "x", sig));
    var bad = sig; bad[63] = 255; assert(!crypto_ed25519::verify_signature(key, "", bad));
    var small: u8[32] = [0; 32]; small[0] = 1; assert(!crypto_ed25519::verify_signature(small, "", sig));
    let next: u8[64] = [81, 28, 164, 151, 196, 212, 39, 11, 9, 139, 26, 253, 90, 228, 227, 185, 81, 165, 218, 44, 157, 166, 233, 192, 82, 143, 87, 97, 136, 54, 118, 231, 223, 110, 76, 15, 14, 27, 90, 10, 68, 68, 244, 41, 139, 24, 130, 221, 130, 47, 177, 19, 60, 189, 73, 171, 251, 153, 108, 135, 205, 91, 133, 6]; assert(crypto_ed25519::verify_signature(key, "hello", next));
    // non-canonical y, short key, long msg > 128B for sha512 multi-block
    var noncan: u8[32] = [255; 32]; noncan[31] = 127; assert(!crypto_ed25519::verify_signature(noncan, "", sig));
    var longm = str(""); for i in 120 { longm.push(65); }
    assert(!crypto_ed25519::verify_signature(key, longm, sig));
    assert(!crypto_ed25519::verify_signature(key[..16], "", sig));
    var bad_r = sig; bad_r[0] = 255; bad_r[31] = 127; for i in 1..31 { bad_r[i] = 255; }
    assert(!crypto_ed25519::verify_signature(key, "", bad_r));
    print("E2E OK");
}
