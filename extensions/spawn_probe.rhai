// spawn_probe.rhai - native spawn (bypasses broken shell handler)
// args: panel binary args_json
let bin = args[1];
let a = args[2];
if bin == "" { return "ERROR usage: spawn_probe panel binary args_json"; }
return internal_spawn_hidden(bin, a);
