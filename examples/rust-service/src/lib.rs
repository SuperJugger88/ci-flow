/// Computes total invoice cents after applying basis-point tax.
///
/// ```
/// assert_eq!(rust_service::total_with_tax_cents(10_000, 2_000), 12_000);
/// ```
#[must_use]
pub fn total_with_tax_cents(subtotal_cents: u64, tax_bps: u64) -> u64 {
    let tax = (subtotal_cents * tax_bps + 5_000) / 10_000;
    subtotal_cents + tax
}

#[cfg(test)]
mod tests {
    use super::total_with_tax_cents;

    #[test]
    fn rounds_half_up_basis_points() {
        assert_eq!(total_with_tax_cents(1_000, 750), 1_075);
        assert_eq!(total_with_tax_cents(0, 2_000), 0);
    }
}
