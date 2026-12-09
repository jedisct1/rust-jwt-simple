use benchmark_simple::*;
use jwt_simple::prelude::*;

fn main() {
    let bench = Bench::new();

    let options = &Options {
        iterations: 1000,
        warmup_iterations: 100,
        min_samples: 5,
        max_samples: 10,
        max_rsd: 1.0,
        ..Default::default()
    };

    macro_rules! bench_signature {
        ($name:expr, $key_pair:expr) => {{
            let kp = $key_pair;
            let pk = kp.public_key();
            let claims = Claims::create(Duration::from_hours(2));
            let token = kp.sign(claims.clone()).unwrap();

            let res = bench.run(options, || kp.sign(claims.clone()).unwrap());
            println!("{:<10} - sign:   {}", $name, res.throughput(1));

            let res = bench.run(options, || {
                pk.verify_token::<NoCustomClaims>(&token, None).unwrap()
            });
            println!("{:<10} - verify: {}", $name, res.throughput(1));
        }};
    }

    bench_signature!("rsa-2048", RS256KeyPair::generate(2048).unwrap());
    bench_signature!("es256", ES256KeyPair::generate());
    bench_signature!("es256k", ES256kKeyPair::generate());
    bench_signature!("es384", ES384KeyPair::generate());
    bench_signature!("ed25519", Ed25519KeyPair::generate());
    bench_signature!("ml-dsa-44", MLDSA44KeyPair::generate());
    bench_signature!("ml-dsa-65", MLDSA65KeyPair::generate());
    bench_signature!("ml-dsa-87", MLDSA87KeyPair::generate());
    #[cfg(feature = "fn-dsa")]
    bench_signature!("fn-dsa-512", FNDSA512KeyPair::generate());
    #[cfg(feature = "uov")]
    bench_signature!("uov-is", UOVIsKeyPair::generate());
}
