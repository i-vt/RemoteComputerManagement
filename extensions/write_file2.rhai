// write_file2.rhai - write arbitrary text via native
// args: panel path content
let p = args[1];
let c = args[2];
if p == "" { return "ERROR usage: write_file2 panel path content"; }
return internal_write(p, c);
