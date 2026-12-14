// seg_get.rhai - retrieve a staged segment (b64 ciphertext) from this pivot.
// args: panel vault_dir token
let vault = args[1];
let token = args[2];
if vault == "" || token == "" {
    return "ERROR usage: seg_get panel vault_dir token";
}
let path = vault + "/" + token;
let data = internal_read(path);
if data.starts_with("Error: ") { return "SEG_GET_ERR " + data; }
return "SEG_GET_B64\n" + data;
