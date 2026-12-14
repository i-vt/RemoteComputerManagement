// seg_ack.rhai - securely erase a staged segment after the edge acks it.
// args: panel vault_dir token [passes]
let vault = args[1];
let token = args[2];
let passes = 1;
if args.len() > 3 && args[3] != "" { passes = parse_int(args[3]); }
if vault == "" || token == "" {
    return "ERROR usage: seg_ack panel vault_dir token [passes]";
}
let path = vault + "/" + token;
let r = internal_secure_erase(path, passes);
if r.starts_with("OK") { return "SEG_ACK_OK " + token; }
return "SEG_ACK_ERR " + r;
