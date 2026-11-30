use std::{
    io::{self, Write},
    path::Path,
};

pub fn write_json(path: &Path, json: &[u8]) -> io::Result<()> {
    let directory = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(json)?;
    temporary.write_all(b"\n")?;
    temporary.persist(path)?;
    Ok(())
}
