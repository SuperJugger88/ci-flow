#[must_use]
pub fn apply_discount_cents(amount_cents: u64, discount_bps: u64) -> u64 {
    let capped_bps = discount_bps.min(10_000);
    let discount = (amount_cents * capped_bps) / 10_000;
    amount_cents - discount
}

#[cfg(test)]
mod tests {
    use super::apply_discount_cents;

    #[test]
    fn applies_bounded_discount() {
        assert_eq!(apply_discount_cents(10_000, 1_500), 8_500);
        assert_eq!(apply_discount_cents(10_000, 25_000), 0);
    }
}
