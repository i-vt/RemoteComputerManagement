// read_file.rhai - return a file's text content (for diagnostics)
// args: panel path
let p = args[1];
if p == "" { return "ERROR usage: read_file panel path"; }
return internal_read(p);
