// seg_put.rhai - store-and-pass: stage ONE encrypted segment on this pivot.
// Pure Rhai, zero deps: pivots never see plaintext, keys, or names - only a
// random token and base64 ciphertext. Payloads are AES-256-GCM (nonce||ct,
// b64) pre-encrypted for the edge; pivots cannot read them.
// args: panel vault_dir token b64_data
let vault = args[1];
let token = args[2];
let data = args[3];
if vault == "" || token == "" || data == "" {
    return "ERROR usage: seg_put panel vault_dir token b64_data";
}
let path = vault + "/" + token;
let r = internal_write(path, data);
if r == "Success" { return "SEG_PUT_OK " + token; }
return "SEG_PUT_ERR " + r;
