//! Benchmarks of the claim lookup (`esdicawt::query`) on issued SD-CWTs.
//!
//! Every benchmark uses SHA-256 (the 'sd_alg') and Ed25519 for signing. The signing scheme is
//! irrelevant to lookups so it is not varied. The tokens are issued once, outside of the measured
//! routine, and cloned before each timed query since `query` consumes its inputs.

use ciborium::Value;
use esdicawt::{
    Holder, Issuer, IssuerParams, StatusParams, TokenQuery,
    spec::{CwtAny, SdCwtClaim, SelectExt},
    vendor::Ed25519Issuer,
};
use std::hint::black_box;

criterion::criterion_group! {
    name = benches;
    config = criterion::Criterion::default().noise_threshold(0.02);
    targets =
        bench_query_plain,
        bench_query_disclosed,
        bench_query_deep_disclosed,
        bench_query_missing,
}

criterion::criterion_main!(benches);

/// A nested chain of maps `{"a": .., "b": <chain of depth-1>}`, with `"a"` holding a simple value
fn nested(depth: usize) -> Value {
    let leaf = Value::Map(vec![
        (Value::Text("a".to_string()), Value::Text("value a".to_string())),
        (Value::Text("b".to_string()), Value::Text("value b".to_string())),
    ]);
    (0..depth).fold(leaf, |acc, _| Value::Map(vec![(Value::Text("b".to_string()), acc)]))
}

/// A claim map of `nb_claims` claims, each mapped to a nested map so that deep queries stay realistic
fn payload(nb_claims: usize) -> Value {
    Value::Map(
        (0..nb_claims)
            .map(|i| (Value::Text(format!("claim{i}")), nested(1)))
            .chain([(Value::Text("deep".to_string()), nested(10))])
            .collect(),
    )
}

/// Issues an SD-CWT where all the payload claims are disclosed
fn issued(nb_claims: usize) -> esdicawt::SdCwtVerified<Value> {
    let issuer_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let holder_signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

    let issuer = Ed25519Issuer::<_>::new(issuer_signing_key.clone());
    let params = IssuerParams {
        protected_claims: None,
        unprotected_claims: None,
        payload: Some(payload(nb_claims).select_all().unwrap()),
        issuer: "https://example.com/i",
        subject: "https://example.com/s".into(),
        audience: Default::default(),
        cti: Default::default(),
        cnonce: Default::default(),
        expiry: None,
        with_not_before: false,
        with_issued_at: false,
        leeway: Default::default(),
        key_location: "https://example.com/k",
        holder_confirmation_key: (&holder_signing_key.verifying_key()).try_into().unwrap(),
        artificial_time: None,
        status: StatusParams {
            status_list_bit_index: 0,
            uri: "https://example.com/sl/1".parse().unwrap(),
        },
    };

    let sd_cwt = issuer.issue_cwt(&mut rand::rng(), params).unwrap();

    let holder = esdicawt::vendor::Ed25519Holder::<Value>::new(holder_signing_key);
    let cks = cose_key::keyset::CoseKeySet::builder().with(&issuer_signing_key.verifying_key()).unwrap().build();
    holder.verify_sd_cwt(&sd_cwt.to_cbor_bytes().unwrap(), Default::default(), &cks).unwrap()
}

/// Times `q` repeated on the token. `query` takes the token by value and removes entries from its
/// salted array, so a fresh clone is supplied (untimed) to each iteration.
fn bench(group: &mut criterion::BenchmarkGroup<criterion::measurement::WallTime>, id: &str, token: &esdicawt::SdCwtVerified<Value>, q: esdicawt::Query) {
    group.bench_function(id.to_string(), move |b| {
        b.iter_batched(
            || (token.clone(), q.clone()),
            |(token, q)| black_box(black_box(&token)).query(q).unwrap(),
            criterion::BatchSize::SmallInput,
        )
    });
}

/// One claim among `nb_claims`, unredacted
fn claim_name(nb_claims: usize) -> esdicawt::Query {
    let name = format!("claim{}", nb_claims - 1);
    vec![esdicawt::QueryElement::ClaimName(SdCwtClaim::from(name.as_str()))].into()
}

/// A depth-4 query descending into the "deep" claim chain
fn deep_name(_depth: usize) -> esdicawt::Query {
    let mut q = vec![esdicawt::QueryElement::ClaimName(SdCwtClaim::from("deep"))];
    q.extend(std::iter::repeat_n(esdicawt::QueryElement::ClaimName(SdCwtClaim::from("b")), 3));
    q.into()
}

fn bench_query_plain(c: &mut criterion::Criterion) {
    let mut group = c.benchmark_group("Lookup plain");
    for nb_claims in [10usize, 100, 1000] {
        let token = issued(nb_claims);
        bench(&mut group, &format!("{nb_claims} claims, top-level"), &token, claim_name(nb_claims));
        bench(&mut group, &format!("{nb_claims} claims, depth 4"), &token, deep_name(4));
    }
    group.finish();
}

fn bench_query_disclosed(c: &mut criterion::Criterion) {
    let mut group = c.benchmark_group("Lookup disclosed");
    for nb_claims in [10usize, 100, 1000] {
        let token = issued(nb_claims);
        bench(&mut group, &format!("{nb_claims} claims, nested redacted"), &token, deep_name(1));
    }
    group.finish();
}

fn bench_query_deep_disclosed(c: &mut criterion::Criterion) {
    let mut group = c.benchmark_group("Lookup deep disclosed");
    let token = issued(100);
    for depth in [2usize, 4, 8] {
        bench(&mut group, &format!("100 claims, depth {depth}"), &token, deep_name(depth));
    }
    group.finish();
}

fn bench_query_missing(c: &mut criterion::Criterion) {
    let mut group = c.benchmark_group("Lookup missing");
    for nb_claims in [10usize, 100, 1000] {
        let token = issued(nb_claims);
        let q: esdicawt::Query = vec![esdicawt::QueryElement::ClaimName(SdCwtClaim::from("absent"))].into();
        bench(&mut group, &format!("{nb_claims} claims"), &token, q);
    }
    group.finish();
}
