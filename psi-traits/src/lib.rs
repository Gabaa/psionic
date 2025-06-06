pub trait PrivateSetIntersection {
    type Input;
    type PrivateInput;
    type Error;

    fn convert_input(input: &Self::Input) -> Result<Self::PrivateInput, Self::Error>;
    fn intersection(
        a_set: &Self::PrivateInput,
        b_set: &Self::PrivateInput,
    ) -> Result<Vec<usize>, Self::Error>;
}
