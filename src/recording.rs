//! A challenger wrapper that records every challenge it hands out.
//!
//! Tests use it to check that the message digest moves the first Fiat-Shamir challenge.

use std::sync::{Arc, Mutex};

use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, CanSampleUniformBits, FieldChallenger,
    GrindingChallenger, ResamplingError,
};
use p3_field::BasedVectorSpace;

use crate::config::Val;

/// One challenge drawn from the sponge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A field or extension-field sample, as base-field coordinates.
    Elem(Vec<Val>),
    /// `bits` random bits.
    Bits { bits: usize, value: usize },
}

#[derive(Clone, Debug)]
pub struct RecordingChallenger<C> {
    pub inner: C,
    pub log: Arc<Mutex<Vec<Event>>>,
}

impl<C> RecordingChallenger<C> {
    pub fn new(inner: C) -> Self {
        Self {
            inner,
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn events(&self) -> Vec<Event> {
        self.log.lock().unwrap().clone()
    }

    fn push(&self, e: Event) {
        self.log.lock().unwrap().push(e);
    }
}

impl<C: CanObserve<T>, T> CanObserve<T> for RecordingChallenger<C> {
    fn observe(&mut self, value: T) {
        self.inner.observe(value);
    }
}

impl<C, T> CanSample<T> for RecordingChallenger<C>
where
    C: CanSample<T>,
    T: BasedVectorSpace<Val>,
{
    fn sample(&mut self) -> T {
        let v = self.inner.sample();
        self.push(Event::Elem(v.as_basis_coefficients_slice().to_vec()));
        v
    }
}

impl<C: CanSampleBits<usize>> CanSampleBits<usize> for RecordingChallenger<C> {
    fn sample_bits(&mut self, bits: usize) -> usize {
        let value = self.inner.sample_bits(bits);
        self.push(Event::Bits { bits, value });
        value
    }
}

impl<C: CanSampleUniformBits<F>, F> CanSampleUniformBits<F> for RecordingChallenger<C> {
    fn sample_uniform_bits<const RESAMPLE: bool>(
        &mut self,
        bits: usize,
    ) -> Result<usize, ResamplingError> {
        let value = self.inner.sample_uniform_bits::<RESAMPLE>(bits)?;
        self.push(Event::Bits { bits, value });
        Ok(value)
    }
}

impl<C: FieldChallenger<Val>> FieldChallenger<Val> for RecordingChallenger<C> {}

impl<C: GrindingChallenger<Witness = Val>> GrindingChallenger for RecordingChallenger<C> {
    type Witness = Val;

    fn grind(&mut self, bits: usize) -> Val {
        self.inner.grind(bits)
    }

    // Proof-of-work checks are not challenges: delegate so they stay out of the log.
    fn check_witness(&mut self, bits: usize, witness: Val) -> bool {
        self.inner.check_witness(bits, witness)
    }
}
