fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let chunks: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
    let chunks: Vec<Vec<u8>> = chunks
        .iter()
        .map(|c| {
            String::from_utf8_lossy(c)
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .into_bytes()
        })
        .collect();
    let refs: Vec<&[u8]> = chunks.iter().map(|c| &c[..]).collect();
    let o = xml_oracle::parse_chunks(&refs, None, None);
    println!("{:?} {:?}", o.error, o.events);
}
