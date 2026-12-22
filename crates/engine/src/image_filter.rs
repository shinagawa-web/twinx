use crate::config::Directive;

const FLAGS: [&str; 2] = ["image_filter_transparency", "image_filter_interlace"];
const QUALITIES: [&str; 2] = ["image_filter_jpeg_quality", "image_filter_webp_quality"];

fn positive(v: &str) -> bool {
    v == "-" || v.bytes().all(|b| b.is_ascii_digit()) && v.parse::<i64>().is_ok_and(|n| n > 0)
}

fn compiled(value: &str, at: &str) -> Result<bool, String> {
    crate::conf::stream::script_variables(value, at, &mut Vec::new())?;
    Ok(value.contains('$'))
}

fn transformation(args: &[String], at: &str) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let invalid = |a: &str| Err(format!("invalid parameter \"{a}\" in {at}"));
    match words[..] {
        ["off" | "test" | "size"] => Ok(()),
        ["rotate", angle] if compiled(angle, at)? || positive(angle) && ["90", "180", "270"].contains(&angle.trim_start_matches('0')) => Ok(()),
        ["rotate", angle] => invalid(angle),
        ["resize" | "crop", ref sizes @ ..] if sizes.len() == 2 => sizes.iter().try_for_each(|v| if compiled(v, at)? || positive(v) { Ok(()) } else { invalid(v) }),
        [first, ..] => invalid(first),
        [] => Ok(()),
    }
}

pub fn refuse(before: &[Directive], d: &Directive) -> Result<(), String> {
    let name = d.name.as_str();
    if name == "image_filter" { return transformation(&d.args, &d.at); }
    if d.args.len() != 1 { return Ok(()); }
    let value = d.args[0].as_str();
    let slot = FLAGS.contains(&name) || name == "image_filter_buffer";
    if slot && before.iter().any(|b| b.name == d.name) { return Err(format!("\"{name}\" directive is duplicate in {}", d.at)); }
    if FLAGS.contains(&name) { return crate::units::flag(d).map(|_| ()).map_err(|e| format!("{e} in {}", d.at)); }
    if name == "image_filter_buffer" { return crate::units::size(value).map(|_| ()).map_err(|e| crate::units::at(d, e)); }
    if !QUALITIES.contains(&name) && name != "image_filter_sharpen" || compiled(value, &d.at)? { return Ok(()); }
    let number = value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<i64>().is_ok_and(|n| n > 0);
    let invalid = if QUALITIES.contains(&name) { !number } else { value == "-" };
    if invalid { return Err(format!("invalid value \"{value}\" in {}", d.at)); }
    Ok(())
}
