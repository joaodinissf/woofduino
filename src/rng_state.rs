//! Ownership state machine for the shared TRNG peripheral.
//!
//! Pure logic, deliberately free of `critical_section`, HAL and async types so
//! it can be exercised by dependency-free host tests and reviewed in
//! isolation. The hardware wrapper in `rng.rs` holds this state machine inside
//! a `critical_section::Mutex<RefCell<..>>` and performs the actual random
//! generation while the peripheral is checked out.
//!
//! Invariants enforced here:
//! - the peripheral can only be used after exactly one successful `init`;
//! - at most one checkout (`take`) is outstanding at any time;
//! - a checkout must be returned exactly once, and only by its owner.

/// Errors returned by [`RngState`] transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    /// `init` was called while the peripheral was already initialized or
    /// checked out.
    AlreadyInitialized,
    /// `take` was called before any successful `init`.
    NotInitialized,
    /// `take` was called while another checkout was outstanding.
    Reentrant,
    /// `give_back` was called without a matching outstanding `take`, or the
    /// returned value does not correspond to a valid peripheral.
    InvalidReturn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State<T> {
    Uninitialized,
    Available(T),
    Busy,
}

/// Tracks ownership of a single shareable resource of type `T`.
pub struct RngState<T> {
    state: State<T>,
}

impl<T> RngState<T> {
    /// Creates the state machine in the `Uninitialized` state.
    pub const fn new() -> Self {
        Self {
            state: State::Uninitialized,
        }
    }

    /// Installs the resource. Fails if already initialized or checked out.
    pub fn init(&mut self, resource: T) -> Result<(), RngError> {
        match self.state {
            State::Uninitialized => {
                self.state = State::Available(resource);
                Ok(())
            }
            State::Available(_) | State::Busy => Err(RngError::AlreadyInitialized),
        }
    }

    /// Checks the resource out for exclusive use, transitioning to `Busy`.
    ///
    /// The caller must return the resource with [`RngState::give_back`].
    pub fn take(&mut self) -> Result<T, RngError> {
        if matches!(&self.state, State::Uninitialized) {
            return Err(RngError::NotInitialized);
        }
        if matches!(&self.state, State::Busy) {
            return Err(RngError::Reentrant);
        }
        // State::Available: swap the resource out, leaving `Busy` behind.
        match core::mem::replace(&mut self.state, State::Busy) {
            State::Available(resource) => Ok(resource),
            _ => unreachable!("available state established above"),
        }
    }

    /// Returns a previously checked-out resource, transitioning back to
    /// `Available`.
    pub fn give_back(&mut self, resource: T) -> Result<(), RngError> {
        match self.state {
            State::Busy => {
                self.state = State::Available(resource);
                Ok(())
            }
            State::Uninitialized | State::Available(_) => Err(RngError::InvalidReturn),
        }
    }

    /// Whether a checkout is currently outstanding.
    #[cfg(test)]
    pub fn is_busy(&self) -> bool {
        matches!(self.state, State::Busy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts how many times it has been "used" so reuse across checkouts can
    /// be observed.
    #[derive(Debug, PartialEq, Eq)]
    struct MockResource {
        uses: u32,
    }

    impl MockResource {
        fn new() -> Self {
            Self { uses: 0 }
        }

        fn use_once(&mut self) {
            self.uses += 1;
        }
    }

    #[test]
    fn take_before_init_is_rejected() {
        let mut state: RngState<MockResource> = RngState::new();
        assert_eq!(state.take(), Err(RngError::NotInitialized));
        assert!(!state.is_busy());
    }

    #[test]
    fn give_back_before_init_is_rejected() {
        let mut state: RngState<MockResource> = RngState::new();
        assert_eq!(
            state.give_back(MockResource::new()),
            Err(RngError::InvalidReturn)
        );
    }

    #[test]
    fn init_then_take_then_give_back_succeeds() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));
        assert!(!state.is_busy());

        let mut resource = state.take().expect("checkout after init");
        assert!(state.is_busy());
        resource.use_once();

        assert_eq!(state.give_back(resource), Ok(()));
        assert!(!state.is_busy());
    }

    #[test]
    fn double_init_is_rejected_and_original_kept() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));
        // Second init must not replace the installed resource.
        assert_eq!(
            state.init(MockResource { uses: 99 }),
            Err(RngError::AlreadyInitialized)
        );

        let resource = state.take().expect("original resource retained");
        assert_eq!(resource.uses, 0);
        assert_eq!(state.give_back(resource), Ok(()));
    }

    #[test]
    fn init_while_busy_is_rejected() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));
        let resource = state.take().expect("checkout");
        assert_eq!(
            state.init(MockResource::new()),
            Err(RngError::AlreadyInitialized)
        );
        assert_eq!(state.give_back(resource), Ok(()));
    }

    #[test]
    fn reentrant_take_is_rejected() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));
        let resource = state.take().expect("first checkout");
        assert_eq!(state.take(), Err(RngError::Reentrant));
        assert!(state.is_busy());
        assert_eq!(state.give_back(resource), Ok(()));
    }

    #[test]
    fn double_give_back_is_rejected() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));
        let resource = state.take().expect("checkout");
        assert_eq!(state.give_back(resource), Ok(()));
        // No checkout is outstanding now; a stray return must be rejected.
        assert_eq!(
            state.give_back(MockResource::new()),
            Err(RngError::InvalidReturn)
        );
    }

    #[test]
    fn resource_is_reusable_across_many_checkouts() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));

        for expected_uses in 1..=5u32 {
            let mut resource = state.take().expect("checkout");
            resource.use_once();
            assert_eq!(resource.uses, expected_uses);
            assert_eq!(state.give_back(resource), Ok(()));
        }

        let resource = state.take().expect("final checkout");
        assert_eq!(resource.uses, 5);
        assert_eq!(state.give_back(resource), Ok(()));
    }

    #[test]
    fn failed_take_does_not_disturb_available_resource() {
        let mut state = RngState::new();
        assert_eq!(state.init(MockResource::new()), Ok(()));

        // Reentrant attempt while busy must not consume the resource.
        let resource = state.take().expect("checkout");
        assert_eq!(state.take(), Err(RngError::Reentrant));
        assert_eq!(state.give_back(resource), Ok(()));

        // The resource is still available afterwards.
        let resource = state.take().expect("resource intact after rejected take");
        assert_eq!(state.give_back(resource), Ok(()));
    }
}
