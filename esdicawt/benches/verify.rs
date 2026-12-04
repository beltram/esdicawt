//! Every role is benchmarked with every signature scheme. They all hash the Salted Disclosed Claims with SHA-256 so that
//! only the signature scheme differs from one column to another.

use ciborium::{Value, value::Error};
use cose_key::{
    confirmation::{CoseKeyConfirmationError, KeyConfirmation},
    keyset::CoseKeySet,
};
use criterion::{BatchSize, BenchmarkGroup, BenchmarkId, Criterion, criterion_group, criterion_main, measurement::WallTime};
use esdicawt::{
    CoseVerifier, Holder, HolderParams, Issuer, IssuerParams, SdCwtVerified, ShallowVerifierParams, StatusParams, Verifier, VerifierParams,
    spec::{CwtAny, NoClaims, Select, SelectExt},
    vendor::*,
};
use itertools::Itertools;
use std::{collections::HashMap, hint::black_box};

type Hasher = sha2::Sha256;

/// A signature scheme, with an issuer and a holder signing with it
trait Scheme {
    const NAME: &'static str;
    type Issuer: Issuer<PayloadClaims = VarSizePayload, ProtectedClaims = NoClaims, UnprotectedClaims = NoClaims>;
    type Holder: Holder<
            IssuerPayloadClaims = VarSizePayload,
            IssuerProtectedClaims = NoClaims,
            IssuerUnprotectedClaims = NoClaims,
            Hasher = Hasher,
            KbtPayloadClaims = NoClaims,
            KbtProtectedClaims = NoClaims,
            KbtUnprotectedClaims = NoClaims,
        >;

    /// A new issuer and the CoseKeySet of its public key
    fn issuer() -> (Self::Issuer, CoseKeySet);
    fn holder() -> Self::Holder;
    /// The 'cnf' claim binding an SD-CWT to `holder`
    fn cnf(holder: &Self::Holder) -> KeyConfirmation;
}

macro_rules! scheme {
    ($scheme:ident, $name:literal, $issuer:ident, $holder:ident, $sk:ty, $cks:expr) => {
        struct $scheme;

        impl Scheme for $scheme {
            const NAME: &'static str = $name;
            type Issuer = $issuer<VarSizePayload, Hasher>;
            type Holder = $holder<VarSizePayload, Hasher>;

            fn issuer() -> (Self::Issuer, CoseKeySet) {
                let issuer = $issuer::<VarSizePayload, Hasher>::new(<$sk>::generate_from_rng(&mut rand::rng()));
                let cks = ($cks)(issuer.signer());
                (issuer, cks)
            }

            fn holder() -> Self::Holder {
                $holder::<VarSizePayload, Hasher>::new(<$sk>::generate_from_rng(&mut rand::rng()))
            }

            fn cnf(holder: &Self::Holder) -> KeyConfirmation {
                holder.verifier().try_into().unwrap()
            }
        }
    };
}

/// For the keys implementing `signature::Keypair`
fn keypair_cks<K: signature::KeypairRef>(signer: &K) -> CoseKeySet
where
    K::VerifyingKey: TryInto<cose_key::CoseKey, Error: Into<cose_key::keyset::CoseKeySetError>>,
{
    CoseKeySet::builder().with_signing_key(signer).unwrap().build()
}

/// `ed25519_dalek::SigningKey::generate` is the only one taking a `CryptoRng`, it gets the same name as the others
trait GenerateFromRng: Sized {
    fn generate_from_rng(rng: &mut rand::rngs::ThreadRng) -> Self;
}

impl GenerateFromRng for ed25519_dalek::SigningKey {
    fn generate_from_rng(rng: &mut rand::rngs::ThreadRng) -> Self {
        Self::generate(rng)
    }
}

macro_rules! generate_from_rng {
    ($($sk:ty: $generate:path),*) => {
        $(
            impl GenerateFromRng for $sk {
                fn generate_from_rng(rng: &mut rand::rngs::ThreadRng) -> Self {
                    <$sk as $generate>::generate_from_rng(rng)
                }
            }
        )*
    };
}

generate_from_rng!(
    ed448_goldilocks::SigningKey: ed448_goldilocks::elliptic_curve::Generate,
    p256::ecdsa::SigningKey: p256::elliptic_curve::Generate,
    p384::ecdsa::SigningKey: p384::elliptic_curve::Generate,
    p521::ecdsa::SigningKey: p521::elliptic_curve::Generate,
    ml_dsa::SigningKey<ml_dsa::MlDsa44>: ml_dsa::Generate,
    ml_dsa::SigningKey<ml_dsa::MlDsa65>: ml_dsa::Generate,
    ml_dsa::SigningKey<ml_dsa::MlDsa87>: ml_dsa::Generate
);

scheme!(Ed25519, "Ed25519", Ed25519Issuer, Ed25519Holder, ed25519_dalek::SigningKey, keypair_cks);
// an Ed448 signing key is not a `signature::Keypair`
scheme!(
    Ed448,
    "Ed448",
    Ed448Issuer,
    Ed448Holder,
    ed448_goldilocks::SigningKey,
    |sk: &ed448_goldilocks::SigningKey| { CoseKeySet::builder().with(&sk.verifying_key()).unwrap().build() }
);
scheme!(P256, "P-256", P256Issuer, P256Holder, p256::ecdsa::SigningKey, keypair_cks);
scheme!(P384, "P-384", P384Issuer, P384Holder, p384::ecdsa::SigningKey, keypair_cks);
scheme!(P521, "P-521", P521Issuer, P521Holder, p521::ecdsa::SigningKey, keypair_cks);
scheme!(MlDsa44, "ML-DSA-44", MlDsa44Issuer, MlDsa44Holder, ml_dsa::SigningKey<ml_dsa::MlDsa44>, keypair_cks);
scheme!(MlDsa65, "ML-DSA-65", MlDsa65Issuer, MlDsa65Holder, ml_dsa::SigningKey<ml_dsa::MlDsa65>, keypair_cks);
scheme!(MlDsa87, "ML-DSA-87", MlDsa87Issuer, MlDsa87Holder, ml_dsa::SigningKey<ml_dsa::MlDsa87>, keypair_cks);

/// Runs `$bench::<S>(args)` for every scheme `S`
macro_rules! for_all_schemes {
    ($bench:ident($($arg:expr),*)) => {
        $bench::<Ed25519>($($arg),*);
        $bench::<Ed448>($($arg),*);
        $bench::<P256>($($arg),*);
        $bench::<P384>($($arg),*);
        $bench::<P521>($($arg),*);
        $bench::<MlDsa44>($($arg),*);
        $bench::<MlDsa65>($($arg),*);
        $bench::<MlDsa87>($($arg),*);
    };
}

/// A relying party accepting the holders of a scheme
struct BenchVerifier<V>(core::marker::PhantomData<V>);

impl<V> Verifier for BenchVerifier<V>
where
    V: CoseVerifier + PartialEq + for<'a> TryFrom<&'a KeyConfirmation, Error = CoseKeyConfirmationError>,
{
    type Error = std::convert::Infallible;
    type HolderVerifier = V;
    type IssuerProtectedClaims = NoClaims;
    type IssuerUnprotectedClaims = NoClaims;
    type IssuerPayloadClaims = VarSizePayload;
    type KbtPayloadClaims = NoClaims;
    type KbtProtectedClaims = NoClaims;
    type KbtUnprotectedClaims = NoClaims;
}

type SchemeVerifier<S> = BenchVerifier<<<S as Scheme>::Holder as Holder>::Verifier>;

fn issue_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("Issuer");
    for i in (0usize..1000).step_by(300) {
        for_all_schemes!(bench_issuer(&mut group, i));
    }
    group.finish();
}

fn bench_issuer<S: Scheme>(group: &mut BenchmarkGroup<WallTime>, i: usize) {
    let (mut rng, issuer, params, ..) = issuer::<S>(&i);
    group.bench_with_input(BenchmarkId::new(S::NAME, i), &params, |b, params| {
        // the params are consumed by the issuer so a fresh copy is supplied (untimed) to each iteration
        b.iter_batched(
            || params.clone(),
            |params| black_box(&issuer).issue_cwt(black_box(&mut rng), params).unwrap(),
            BatchSize::LargeInput,
        )
    });
}

fn holder_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("Holder");
    for i in (0usize..1000).step_by(300) {
        for_all_schemes!(bench_holder(&mut group, i));
    }
    group.finish();
}

fn bench_holder<S: Scheme>(group: &mut BenchmarkGroup<WallTime>, i: usize) {
    let (holder, sd_cwt, _) = holder::<S>(&i);
    group.bench_with_input(BenchmarkId::new(S::NAME, i), &sd_cwt, |b, sd_cwt| {
        // the SD-CWT and params are consumed by the holder so fresh ones are supplied (untimed) to each iteration
        b.iter_batched(
            || (sd_cwt.clone(), holder_params()),
            |(sd_cwt, params)| black_box(&holder).new_presentation(sd_cwt, params).unwrap(),
            BatchSize::LargeInput,
        )
    });
}

fn verifier_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("Verifier");
    for i in (0usize..1000).step_by(300) {
        for_all_schemes!(bench_verifier(&mut group, i));
    }
    group.finish();
}

fn bench_verifier<S: Scheme>(group: &mut BenchmarkGroup<WallTime>, i: usize) {
    // verification does not consume its inputs so they are built once, outside of the measured routine
    let (verifier, sd_kbt, params, cks) = verifier::<S>(&i);
    group.bench_with_input(BenchmarkId::new(S::NAME, i), &sd_kbt, |b, sd_kbt| {
        b.iter(|| black_box(&verifier).verify_sd_kbt(black_box(sd_kbt), black_box(&params), None, black_box(&cks)).unwrap())
    });
}

fn verifier_batch_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("Verifier Batch");
    for (nb_claims, nb_sd_kbt) in [10usize, 100, 1000].iter().cartesian_product((1usize..1000).step_by(300)) {
        for_all_schemes!(bench_verifier_batch(&mut group, *nb_claims, nb_sd_kbt));
    }
    group.finish();
}

fn bench_verifier_batch<S: Scheme>(group: &mut BenchmarkGroup<WallTime>, nb_claims: usize, nb_sd_kbt: usize) {
    let id = BenchmarkId::new(S::NAME, format!("{nb_sd_kbt} SD-KBT with {nb_claims} claims"));
    // building a batch is expensive so it is only done for the benchmarks selected by the filter, the first time criterion
    // runs this one, then reused for the following runs since verification does not consume its inputs
    let input = std::cell::OnceCell::new();

    // one function per claims count so that each gets its own "time vs. batch size" series
    group.bench_function(id, |b| {
        let (verifier, sd_kbts, params, cks) = input.get_or_init(|| {
            let (verifier, sd_kbts, params, cks) = verifier_batch::<S>(nb_claims, nb_sd_kbt);
            let batch = sd_kbts.iter().map(|sd_kbt| (sd_kbt.as_slice(), &params, None)).collect::<Vec<_>>();
            assert!(verifier.verify_sd_kbt_batch(&batch, &cks).into_iter().all(|r| r.is_ok()));
            (verifier, sd_kbts, params, cks)
        });
        let batch = sd_kbts.iter().map(|sd_kbt| (sd_kbt.as_slice(), params, None)).collect::<Vec<_>>();
        b.iter(|| black_box(verifier).verify_sd_kbt_batch(black_box(&batch), black_box(cks)))
    });
}

#[allow(dead_code)]
fn shallow_verifier_bench(c: &mut Criterion) {
    let mut group = c.benchmark_group("Shallow Verifier");
    for i in (1usize..1000).step_by(300) {
        for_all_schemes!(bench_shallow_verifier(&mut group, i));
    }
    group.finish();
}

#[allow(dead_code)]
fn bench_shallow_verifier<S: Scheme>(group: &mut BenchmarkGroup<WallTime>, i: usize) {
    // verification does not consume its inputs so they are built once, outside of the measured routine
    let (verifier, sd_kbt, params, cks) = shallow_verifier::<S>(&i);
    group.bench_with_input(BenchmarkId::new(S::NAME, i), &sd_kbt, |b, sd_kbt| {
        b.iter(|| {
            black_box(&verifier)
                .shallow_verify_sd_kbt(black_box(sd_kbt), black_box(&params), None, black_box(&cks))
                .unwrap()
        })
    });
}

type IssuerSetup<'a, S> = (
    rand::rngs::ThreadRng,
    <S as Scheme>::Issuer,
    IssuerParams<'a, VarSizePayload>,
    CoseKeySet,
    <S as Scheme>::Holder,
);

fn issuer<S: Scheme>(nb_claims: &usize) -> IssuerSetup<'_, S> {
    let (issuer, cks) = S::issuer();
    let holder = S::holder();
    let issuer_params = issuer_params::<S>(nb_claims, &holder);
    (rand::rng(), issuer, issuer_params, cks, holder)
}

fn issuer_params<'a, S: Scheme>(nb_claims: &usize, holder: &S::Holder) -> IssuerParams<'a, VarSizePayload> {
    IssuerParams {
        protected_claims: None,
        unprotected_claims: None,
        payload: Some(VarSizePayload::new(*nb_claims)),
        issuer: "",
        subject: "subject".into(),
        audience: None,
        expiry: None,
        with_not_before: false,
        with_issued_at: false,
        cti: None,
        cnonce: None,
        artificial_time: None,
        leeway: Default::default(),
        key_location: "",
        holder_confirmation_key: holder_cnf::<S>(holder),
        status: StatusParams {
            status_list_bit_index: 0,
            uri: "https://example.com/statuslists/1".parse().unwrap(),
        },
    }
}

/// A holder's verifying key converts into a 'cnf' claim the way the Verifier reads it back
fn holder_cnf<S: Scheme>(holder: &S::Holder) -> KeyConfirmation {
    let cnf = S::cnf(holder);
    assert!(<S::Holder as Holder>::Verifier::try_from(&cnf).unwrap() == *holder.verifier());
    cnf
}

fn holder<S: Scheme>(nb_claims: &usize) -> (S::Holder, SdCwtVerified<VarSizePayload, Hasher>, CoseKeySet) {
    let (mut rng, issuer, issuer_params, cks, holder) = issuer::<S>(nb_claims);
    let sd_cwt = issuer.issue_cwt(&mut rng, issuer_params).unwrap();

    let sd_cwt = holder.verify_sd_cwt(&sd_cwt.to_cbor_bytes().unwrap(), Default::default(), &cks).unwrap();
    (holder, sd_cwt, cks)
}

fn holder_params() -> HolderParams<'static> {
    HolderParams {
        presentation: Default::default(),
        audience: "",
        cnonce: None,
        iat_or_cti: esdicawt::KbtIatOrCti::Iat {
            expiry: None,
            with_not_before: false,
            cti: None,
        },
        artificial_time: None,
        time_verification: Default::default(),
        leeway: Default::default(),
        extra_kbt_protected: None,
        extra_kbt_unprotected: None,
        extra_kbt_payload: None,
    }
}

fn verifier_params() -> VerifierParams<'static> {
    VerifierParams {
        expected_subject: "subject",
        expected_issuer: None,
        expected_audience: None,
        expected_kbt_audience: &[],
        expected_cnonce: None,
        sd_cwt_leeway: Default::default(),
        sd_kbt_leeway: Default::default(),
        sd_cwt_time_verification: Default::default(),
        sd_kbt_time_verification: Default::default(),
        artificial_time: None,
    }
}

fn verifier<S: Scheme>(nb_claims: &usize) -> (SchemeVerifier<S>, Vec<u8>, VerifierParams<'static>, CoseKeySet) {
    let (holder, sd_cwt, cks) = holder::<S>(nb_claims);
    let sd_kbt = holder.new_presentation_raw(sd_cwt, holder_params()).unwrap();
    (BenchVerifier(Default::default()), sd_kbt, verifier_params(), cks)
}

fn verifier_batch<S: Scheme>(nb_claims: usize, nb_sd_kbt: usize) -> (SchemeVerifier<S>, Vec<Vec<u8>>, VerifierParams<'static>, CoseKeySet) {
    let (mut rng, issuer, issuer_params, cks, holder) = issuer::<S>(&nb_claims);

    let mut sd_kbts = Vec::with_capacity(nb_sd_kbt);
    for _ in 0..nb_sd_kbt {
        let sd_cwt = issuer.issue_cwt(&mut rng, issuer_params.clone()).unwrap();
        let sd_cwt = holder.verify_sd_cwt(&sd_cwt.to_cbor_bytes().unwrap(), Default::default(), &cks).unwrap();
        let sd_kbt = holder.new_presentation_raw(sd_cwt, holder_params()).unwrap();
        sd_kbts.push(sd_kbt);
    }

    (BenchVerifier(Default::default()), sd_kbts, verifier_params(), cks)
}

fn shallow_verifier<S: Scheme>(i: &usize) -> (SchemeVerifier<S>, Vec<u8>, ShallowVerifierParams, CoseKeySet) {
    let (holder, sd_cwt, cks) = holder::<S>(i);

    let sd_kbt = holder.new_presentation_raw(sd_cwt, holder_params()).unwrap();

    let params = ShallowVerifierParams {
        sd_cwt_leeway: Default::default(),
        sd_kbt_leeway: Default::default(),
        sd_cwt_time_verification: Default::default(),
        sd_kbt_time_verification: Default::default(),
        artificial_time: None,
    };

    (BenchVerifier(Default::default()), sd_kbt, params, cks)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct VarSizePayload(HashMap<String, String>);

impl VarSizePayload {
    fn new(len: usize) -> Self {
        let map = (0..len).map(|_| (rand_str(6), rand_str(6))).collect::<HashMap<String, String>>();
        Self(map)
    }
}

impl Select for VarSizePayload {
    fn select(mut self) -> Result<Value, Error> {
        self.select_all()
    }
}

fn rand_str(size: usize) -> String {
    use rand::RngExt as _;
    rand::rng().sample_iter(&rand::distr::Alphanumeric).take(size).map(char::from).collect::<String>()
}

criterion_group!(benches, issue_bench, holder_bench, verifier_bench, verifier_batch_bench /*, shallow_verifier_bench*/);
criterion_main!(benches);
