pub fn cents_with_tax(subtotal: u64, rate_bps: u64) -> u64 {
    subtotal + (subtotal * rate_bps) / 10_000
}

fn main() {
    println!("{}", cents_with_tax(1_000, 2_000));
}

#[cfg(test)]
mod tests {
    use super::cents_with_tax;

    #[test]
    fn computes_tax_in_basis_points() {
        assert_eq!(cents_with_tax(1_000, 2_000), 1_200);
    }
}
