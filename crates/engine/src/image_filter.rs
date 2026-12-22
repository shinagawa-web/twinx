use crate::config::Directive;

const FLAGS: [&str; 2] = ["image_filter_transparency", "image_filter_interlace"];
const QUALITIES: [&str; 2] = ["image_filter_jpeg_quality", "image_filter_webp_quality"];

pub fn takes(args: &[String]) -> bool {
    let positive = |v: &str| v == "-" || v.bytes().all(|b| b.is_ascii_digit()) && v.parse::<i64>().is_ok_and(|n| n > 0);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["off" | "test" | "size"] => true,
        ["rotate", angle] => angle.contains('$') || positive(angle) && ["90", "180", "270"].contains(&angle.trim_start_matches('0')),
        ["resize" | "crop", width, height] => [width, height].iter().all(|v| v.contains('$') || positive(v)),
        _ => false,
    }
}

pub fn refuse(block: &[Directive], i: usize) -> Result<(), String> {
    let d = &block[i];
    let name = d.name.as_str();
    if d.args.len() != 1 { return Ok(()); }
    let value = d.args[0].as_str();
    let slot = FLAGS.contains(&name) || name == "image_filter_buffer";
    if slot && block[..i].iter().any(|b| b.name == d.name) { return Err(format!("\"{name}\" directive is duplicate in {}", d.at)); }
    if FLAGS.contains(&name) { return crate::units::flag(d).map(|_| ()).map_err(|e| format!("{e} in {}", d.at)); }
    if name == "image_filter_buffer" { return crate::units::size(value).map(|_| ()).map_err(|e| crate::units::at(d, e)); }
    if value.contains('$') { return Ok(()); }
    let positive = value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<i64>().is_ok_and(|n| n > 0);
    let invalid = (QUALITIES.contains(&name) && !positive) || (name == "image_filter_sharpen" && value == "-");
    if invalid { return Err(format!("invalid value \"{value}\" in {}", d.at)); }
    Ok(())
}
