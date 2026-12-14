/*
BLUF: Detect the RCM operator web panel as deployed on disk. The panel is
a single-page app with fixed page modules and API routes. Content is a
stable signal across releases.
Source audit: github.com/i-vt/RemoteComputerManagement
Scope: web roots, cloned repos, compressed panel bundles, and phishing
lures that clone the panel look.
*/

rule RCM_Panel_WebApp
{
    meta:
        description = "RCM operator panel files: API routes plus panel UI strings"
        confidence  = "high"
    strings:
        $p1 = "/api/rportfwds" ascii
        $p2 = "/api/topology/plan" ascii
        $p3 = "/api/alerts/events/read_all" ascii
        $p4 = "/api/auth/change_password" ascii
        $p5 = "/api/toolpacks" ascii
        $p6 = "/api/loot/zip" ascii
        $p7 = "/api/loot/hash" ascii
        $u1 = "Loot preview" ascii
        $u2 = "Manage extensions" ascii
        $u3 = "ext:load" ascii
    condition:
        2 of ( $p* ) or
        ( 1 of ( $p* ) and 1 of ( $u* ) ) or
        ( $u1 and $u2 )
}
