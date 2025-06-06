pub trait PrivateSetIntersection {
    type InputValues;
    type Secret;
    type HiddenInputValues;
    type SharedPrivateSet;
    type Error;

    fn convert_input(
        input: &Self::InputValues,
    ) -> Result<(Self::HiddenInputValues, Self::Secret), Self::Error>;

    fn compute_shared_private_set(
        secret: &Self::Secret,
        other_set: &Self::HiddenInputValues,
    ) -> Result<Self::SharedPrivateSet, Self::Error>;

    fn intersection(
        local_set: &Self::SharedPrivateSet,
        other_set: &Self::SharedPrivateSet,
    ) -> Result<Vec<usize>, Self::Error>;
}
