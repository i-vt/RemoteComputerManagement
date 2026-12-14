use rcm::agent::kerb;
fn main() {
    let realm = std::env::args().nth(1).unwrap();
    let user = std::env::args().nth(2).unwrap();
    let secret = std::env::args().nth(3).unwrap();
    let req = kerb::debug_as_req_bytes(&realm, &user, &secret).unwrap();
    for b in &req { print!("{:02x}", b); }
    println!();
}
