fn main() -> std::io::Result<()> {
    aethon::run().map_err(|e| std::io::Error::other(e.to_string()))
}
