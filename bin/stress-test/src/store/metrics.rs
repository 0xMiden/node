use std::time::Duration;

/// Prints a summary of the benchmark results, including the average and various percentile request
/// latencies to help diagnose performance outliers.
pub fn print_summary(times: &[Duration]) {
    let Some([p50_time, p95_time, p99_time, p99_9_time]) = percentiles(times) else {
        return;
    };
    let avg_time = times.iter().sum::<Duration>() / times.len() as u32;

    println!("Average request latency: {avg_time:?}");
    println!("P50 request latency: {p50_time:?}");
    println!("P95 request latency: {p95_time:?}");
    println!("P99 request latency: {p99_time:?}");
    println!("P99.9 request latency: {p99_9_time:?}");
}

/// Returns P50, P95, P99, and P99.9, or `None` if there are no samples.
fn percentiles(times: &[Duration]) -> Option<[Duration; 4]> {
    if times.is_empty() {
        return None;
    }

    let mut sorted = times.to_vec();
    sorted.sort_unstable();

    // Match the benchmark CLI's zero-based floor index, including the upper median for even counts.
    let pick = |num: usize, den: usize| sorted[sorted.len() * num / den];
    Some([pick(50, 100), pick(95, 100), pick(99, 100), pick(999, 1_000)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p50_is_the_middle_load_state_latency() {
        let times = [38_623_292, 20_376_417, 17_526_916].map(Duration::from_nanos);
        let [p50, p95, p99, p99_9] = percentiles(&times).unwrap();

        assert_eq!(p50, Duration::from_nanos(20_376_417));
        assert_eq!([p95, p99, p99_9], [Duration::from_nanos(38_623_292); 3]);
    }

    #[test]
    fn p50_uses_the_upper_median_for_even_sample_counts() {
        let times = [4, 1, 3, 2].map(Duration::from_millis);
        let [p50, ..] = percentiles(&times).unwrap();

        assert_eq!(p50, Duration::from_millis(3));
    }

    #[test]
    fn tail_percentiles_do_not_round_up_to_the_next_sample() {
        let times: Vec<_> = (1..=1_001).map(Duration::from_millis).collect();

        assert_eq!(percentiles(&times).unwrap(), [501, 951, 991, 1_000].map(Duration::from_millis));
    }

    #[test]
    fn a_single_sample_is_returned_for_all_percentiles() {
        let time = Duration::from_millis(7);
        assert_eq!(percentiles(&[time]), Some([time; 4]));
    }

    #[test]
    fn no_samples_have_no_percentiles() {
        assert_eq!(percentiles(&[]), None);
    }
}
