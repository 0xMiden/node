//! Shared formatting helpers and the gRPC-Web probe placeholder used across cards.
//!
//! Numbers are shortened for reading at a glance: amounts keep at most one decimal and large
//! amounts use the suffixes K, M, B and T, while counters get thousands separators. A shortened
//! value carries its exact value in a tooltip. Identifiers such as block numbers and chain IDs are
//! shown as they are, so they can be copied and searched.

use std::time::Duration;

use maud::{Markup, PreEscaped, html};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::remote_prover::ProofType;
use crate::status::Status;

pub(super) const COPY_ICON_SVG: &str = r#"<svg class="copy-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>"#;

/// Standard label/value row used inside `nested-status` blocks.
pub(super) fn metric_row(label: &str, value: &str) -> Markup {
    metric_row_with(label, &html! { (value) })
}

/// Label/value row whose value is already rendered, such as an amount with its exact value in a
/// tooltip.
pub(super) fn metric_row_with(label: &str, value: &Markup) -> Markup {
    html! {
        div class="metric-row" {
            span class="metric-label" { (label) }
            span class="metric-value" { (value) }
        }
    }
}

/// Inline copy-to-clipboard button. `label` appears in the tooltip ("Copy full {label}"); `value`
/// is the literal text written to the clipboard via the JS helper.
pub(super) fn copy_button(value: &str, label: &str) -> Markup {
    let onclick = format!("copyToClipboard({}, event)", json_string(value));
    html! {
        button class="copy-button" onclick=(onclick) title={"Copy full " (label)} {
            (PreEscaped(COPY_ICON_SVG))
        }
    }
}

/// Full value followed by a copy button.
pub(super) fn copyable_value(value: &str, label: &str) -> Markup {
    html! {
        span class="value-text" title=(value) { (value) }
        (copy_button(value, label))
    }
}

/// Placeholder div that `probes.js` populates with the live gRPC-Web probe result. Using a
/// placeholder keeps the maud templates free of JS-rendered content while preserving the visual
/// slot in the card.
pub(super) fn probe_section_placeholder() -> Markup {
    html! {
        div class="probe-section" {
            div class="probe-result probe-pending" {
                span class="probe-spinner" {}
                span class="probe-status-badge" { "gRPC-Web: Checking..." }
            }
        }
    }
}

/// Returns a prefix of `value` no longer than `max_len` bytes, snapping back to the nearest UTF-8
/// char boundary so this never panics on multi-byte input. Callers in this module currently pass
/// hex strings or ASCII names, but the boundary check keeps the helper safe to reuse.
pub(super) fn truncate(value: &str, max_len: usize) -> &str {
    if value.len() <= max_len {
        return value;
    }
    let mut end = max_len;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Renders the numeric value when the service is healthy, otherwise `-`. Mirrors the convention
/// used across cards: stale numbers from an unhealthy probe are not shown.
pub(super) fn num_or_dash(value: u64, healthy: bool) -> String {
    if healthy { value.to_string() } else { "-".to_string() }
}

/// Renders a counter with thousands separators when the service is healthy, otherwise `-`.
pub(super) fn count_or_dash(value: u64, healthy: bool) -> String {
    if healthy { format_count(value) } else { "-".to_string() }
}

/// Renders a commitment with copy button when healthy and non-empty, `-` otherwise.
pub(super) fn commitment_or_dash(value: &str, label: &str, healthy: bool) -> Markup {
    if healthy && !value.is_empty() {
        copyable_value(value, label)
    } else {
        html! { "-" }
    }
}

/// Formats the share of successful attempts as a percentage with at most one decimal.
pub(super) fn format_success_rate(success: u64, failure: u64) -> String {
    let total = u128::from(success) + u128::from(failure);
    if total == 0 {
        return "N/A".to_string();
    }
    format!("{}%", tenths(div_round(u128::from(success) * 1000, total)))
}

pub(super) fn proof_type_label(proof_type: &ProofType) -> &'static str {
    match proof_type {
        ProofType::Transaction => "Transaction",
        ProofType::Block => "Block",
        ProofType::Batch => "Batch",
        ProofType::Unknown => "Unknown",
    }
}

pub(super) fn status_label(status: &Status) -> &'static str {
    match status {
        Status::Healthy => "Healthy",
        Status::Unhealthy => "Unhealthy",
        Status::Unknown => "Unknown",
    }
}

fn json_string(value: &str) -> String {
    serde_json::to_string(value).expect("string serialisation is infallible")
}

/// Formats a Unix timestamp as a UTC date and time, or `-` when it is unset or invalid.
pub(super) fn format_timestamp(secs: u64) -> String {
    if secs == 0 {
        return "-".to_string();
    }
    let Ok(unix) = i64::try_from(secs) else {
        return "-".to_string();
    };
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(unix) else {
        return "-".to_string();
    };
    let fmt = format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");
    dt.format(&fmt).unwrap_or_else(|_| "-".to_string())
}

/// Renders how long ago a Unix timestamp was, relative to `now`, with the date and time in its
/// tooltip.
///
/// A timestamp after `now`, which clock skew between hosts can cause, reads as "just now".
pub(super) fn relative_time(secs: u64, now: u64) -> Markup {
    if secs == 0 {
        return html! { "-" };
    }
    let age = now.saturating_sub(secs);
    let ago = match age {
        0 => "just now".to_string(),
        1..60 => format!("{age}s ago"),
        60..3_600 => format!("{}m ago", age / 60),
        3_600..86_400 => format!("{}h ago", age / 3_600),
        _ => format!("{}d ago", age / 86_400),
    };
    html! { span class="relative-time" title=(format_timestamp(secs)) { (ago) } }
}

/// Formats a duration given in milliseconds, such as `850 ms`, `1.2 s` or `2m 13s`.
pub(super) fn format_duration_ms(ms: u64) -> String {
    let ms = u128::from(ms);
    match ms {
        0..1_000 => format!("{ms} ms"),
        // Below this, the duration rounds to less than 60 seconds.
        1_000..59_950 => format!("{} s", tenths(div_round(ms, 100))),
        _ => format_duration_secs(u64::try_from(div_round(ms, 1_000)).unwrap_or(u64::MAX)),
    }
}

/// Formats a number of seconds as a human-readable duration, such as `2m 13s`.
pub(super) fn format_duration_secs(secs: u64) -> String {
    humantime::format_duration(Duration::from_secs(secs)).to_string()
}

/// Formats a size in bytes with binary units and at most one decimal, such as `1.5 KB`.
pub(super) fn format_bytes(bytes: usize) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let bytes = u128::try_from(bytes).expect("a usize fits in a u128");
    let mut unit_size = 1024;
    for (index, unit) in UNITS.iter().enumerate() {
        let size = div_round(bytes * 10, unit_size);
        // A size that rounds to 1024 of a unit is shown in the next unit.
        if size < 10_240 || index == UNITS.len() - 1 {
            return format!("{} {unit}", tenths(size));
        }
        unit_size *= 1024;
    }
    unreachable!("the last unit always returns")
}

/// Formats a counter with thousands separators, such as `1,234,567`.
pub(super) fn format_count(value: impl Into<u128>) -> String {
    group_thousands(&value.into().to_string())
}

/// Renders base units as a short token amount, such as `1.2M USDC`, with the exact amount in its
/// tooltip.
pub(super) fn token_amount(amount: impl Into<u128>, decimals: u8, unit: &str) -> Markup {
    let amount = amount.into();
    short_value(
        &format!("{} {unit}", short_amount(amount, decimals)),
        format!("{} {unit}", exact_amount(amount, decimals)),
    )
}

/// Renders a short value, with the exact value in its tooltip when the two differ.
pub(super) fn short_value(short: &str, exact: String) -> Markup {
    html! { span class="amount" title=[(short != exact).then_some(exact)] { (short) } }
}

/// Formats base units as a short decimal number for display.
///
/// Amounts of a thousand or more use the suffixes K, M, B and T. Smaller amounts keep one decimal,
/// except non-zero amounts that would round to zero, which keep two significant digits instead.
/// Rounding is half-up and a trailing `.0` is omitted.
pub(super) fn short_amount(amount: impl Into<u128>, decimals: u8) -> String {
    const SUFFIXES: [(&str, u32); 4] = [("K", 3), ("M", 6), ("B", 9), ("T", 12)];

    let amount = amount.into();
    let decimals = u32::from(decimals);
    let whole = 10u128.checked_pow(decimals).map_or(0, |unit| amount / unit);
    if let Some(index) = SUFFIXES.iter().rposition(|(_, exponent)| whole >= 10u128.pow(*exponent)) {
        let (suffix, exponent) = SUFFIXES[index];
        let short = div_round_pow10(amount, decimals + exponent - 1);
        // An amount that rounds to 1000 of a suffix is shown as 1 of the next one.
        return match SUFFIXES.get(index + 1) {
            Some((next, _)) if short >= 10_000 => format!("1{next}"),
            _ => format!("{}{suffix}", tenths(short)),
        };
    }
    let short = match decimals {
        0 => amount * 10,
        _ => div_round_pow10(amount, decimals - 1),
    };
    if short >= 10_000 {
        "1K".to_string()
    } else if short > 0 || amount == 0 {
        tenths(short)
    } else {
        significant_fraction(amount, decimals)
    }
}

/// Formats base units as an exact decimal number with thousands separators, omitting trailing
/// fractional zeros.
pub(super) fn exact_amount(amount: impl Into<u128>, decimals: u8) -> String {
    let value = decimal_amount(amount, decimals);
    match value.split_once('.') {
        Some((whole, fraction)) => format!("{}.{fraction}", group_thousands(whole)),
        None => group_thousands(&value),
    }
}

/// Formats base units as an exact decimal number, omitting trailing fractional zeros.
fn decimal_amount(amount: impl Into<u128>, decimals: u8) -> String {
    let amount = amount.into();
    let decimals = usize::from(decimals);
    let mut value = format!("{amount:0width$}", width = decimals + 1);
    if decimals > 0 {
        value.insert(value.len() - decimals, '.');
        value.truncate(value.trim_end_matches('0').trim_end_matches('.').len());
    }
    value
}

/// Formats an amount below 0.05, given in base units, with two significant digits.
fn significant_fraction(amount: u128, decimals: u32) -> String {
    let digits = u32::try_from(amount.to_string().len()).expect("a u128 has at most 39 digits");
    // The amount has `zeros` zeros between the decimal point and its first significant digit.
    let mut zeros = decimals - digits;
    let mut significant = match digits {
        1 | 2 => amount,
        _ => div_round_pow10(amount, digits - 2),
    };
    if significant >= 100 {
        significant /= 10;
        zeros -= 1;
    }
    let mut value = format!("0.{}{significant}", "0".repeat(zeros as usize));
    value.truncate(value.trim_end_matches('0').len());
    value
}

/// Formats a number of tenths with at most one decimal, omitting a trailing `.0`.
fn tenths(value: u128) -> String {
    let whole = group_thousands(&(value / 10).to_string());
    match value % 10 {
        0 => whole,
        fraction => format!("{whole}.{fraction}"),
    }
}

/// Inserts a comma between each group of three digits of a string of digits.
fn group_thousands(digits: &str) -> String {
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// Divides `value` by `10^exponent`, rounding half-up.
fn div_round_pow10(value: u128, exponent: u32) -> u128 {
    // A divisor beyond the range of `u128` is more than twice any `u128`, so the quotient rounds to
    // zero.
    10u128.checked_pow(exponent).map_or(0, |divisor| div_round(value, divisor))
}

/// Divides `value` by `divisor`, rounding half-up.
fn div_round(value: u128, divisor: u128) -> u128 {
    let quotient = value / divisor;
    let remainder = value % divisor;
    if remainder >= divisor - remainder {
        quotient + 1
    } else {
        quotient
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::zero(0, 6, "0")]
    #[case::whole(1_000_000, 6, "1")]
    #[case::one_decimal(1_500_000, 6, "1.5")]
    #[case::rounds_half_up(1_250_000, 6, "1.3")]
    #[case::omits_a_trailing_zero(1_040_000, 6, "1")]
    #[case::no_decimals(42, 0, "42")]
    #[case::smallest_one_decimal(50_000, 6, "0.1")]
    #[case::small_amount(7, 6, "0.000007")]
    #[case::two_significant_digits(123, 4, "0.012")]
    #[case::significant_digits_round_up(996, 7, "0.0001")]
    #[case::thousands(1_234_500, 3, "1.2K")]
    #[case::rounds_up_to_the_first_suffix(999_960, 3, "1K")]
    #[case::rounds_up_to_the_next_suffix(999_960_000, 3, "1M")]
    #[case::stays_below_the_next_suffix(999_940_000, 3, "999.9K")]
    #[case::millions(1_234_567, 0, "1.2M")]
    #[case::billion(999_950_000, 0, "1B")]
    #[case::beyond_the_largest_suffix(1_234_567_000_000_000, 0, "1,234.6T")]
    #[case::decimals_beyond_the_range_of_u128(u128::MAX, 40, "0.034")]
    fn short_amounts_keep_at_most_one_decimal(
        #[case] amount: u128,
        #[case] decimals: u8,
        #[case] expected: &str,
    ) {
        assert_eq!(short_amount(amount, decimals), expected);
    }

    #[rstest]
    #[case(0, 6, "0")]
    #[case(1, 6, "0.000001")]
    #[case(123_456, 6, "0.123456")]
    #[case(1_000_000, 6, "1")]
    #[case(1_230_000, 6, "1.23")]
    #[case(1000, 0, "1,000")]
    #[case(1_234_567_890_123, 6, "1,234,567.890123")]
    #[case(u64::MAX, 18, "18.446744073709551615")]
    #[case(1, 20, "0.00000000000000000001")]
    fn exact_amounts_preserve_precision(
        #[case] amount: u64,
        #[case] decimals: u8,
        #[case] expected: &str,
    ) {
        assert_eq!(exact_amount(amount, decimals), expected);
    }

    #[test]
    fn token_amount_shows_the_exact_amount_only_when_it_is_rounded() {
        assert_eq!(
            token_amount(1_234_567_890u64, 6, "USDC").into_string(),
            r#"<span class="amount" title="1,234.56789 USDC">1.2K USDC</span>"#
        );
        assert_eq!(
            token_amount(1_500_000u64, 6, "USDC").into_string(),
            r#"<span class="amount">1.5 USDC</span>"#
        );
    }

    #[rstest]
    #[case(0, "0")]
    #[case(999, "999")]
    #[case(1_000, "1,000")]
    #[case(1_234_567, "1,234,567")]
    fn counts_have_thousands_separators(#[case] value: u64, #[case] expected: &str) {
        assert_eq!(format_count(value), expected);
    }

    #[rstest]
    #[case(0, "0 ms")]
    #[case(850, "850 ms")]
    #[case(1_000, "1 s")]
    #[case(1_234, "1.2 s")]
    #[case(59_949, "59.9 s")]
    #[case(59_950, "1m")]
    #[case(133_400, "2m 13s")]
    fn durations_use_the_largest_fitting_unit(#[case] ms: u64, #[case] expected: &str) {
        assert_eq!(format_duration_ms(ms), expected);
    }

    #[rstest]
    #[case(512, "512 B")]
    #[case(2_048, "2 KB")]
    #[case(1_536, "1.5 KB")]
    #[case(1_048_575, "1 MB")]
    #[case(1_572_864, "1.5 MB")]
    fn sizes_use_binary_units(#[case] bytes: usize, #[case] expected: &str) {
        assert_eq!(format_bytes(bytes), expected);
    }

    #[rstest]
    #[case(0, 0, "N/A")]
    #[case(1, 0, "100%")]
    #[case(9, 1, "90%")]
    #[case(2, 1, "66.7%")]
    fn success_rates_keep_at_most_one_decimal(
        #[case] success: u64,
        #[case] failure: u64,
        #[case] expected: &str,
    ) {
        assert_eq!(format_success_rate(success, failure), expected);
    }

    const NOW: u64 = 1_609_459_200;

    #[rstest]
    #[case::unset(0, "-")]
    #[case::now(NOW, "just now")]
    #[case::clock_skew(NOW + 5, "just now")]
    #[case::seconds(NOW - 12, "12s ago")]
    #[case::minutes(NOW - 5 * 60 - 59, "5m ago")]
    #[case::hours(NOW - 3 * 3_600, "3h ago")]
    #[case::days(NOW - 2 * 86_400, "2d ago")]
    fn relative_times_use_the_largest_unit(#[case] secs: u64, #[case] expected: &str) {
        let html = relative_time(secs, NOW).into_string();

        assert!(html.contains(&format!(">{expected}<")) || html == expected, "got {html}");
    }

    #[test]
    fn relative_time_shows_the_date_in_its_tooltip() {
        assert!(
            relative_time(NOW - 60, NOW)
                .into_string()
                .contains(r#"title="2020-12-31 23:59:00 UTC""#)
        );
    }
}
