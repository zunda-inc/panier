use hickory_resolver::config::{LookupIpStrategy, ResolverOpts};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::{Resolver, TokioResolver};

pub fn build_hickory_resolver() -> Result<Resolver<TokioRuntimeProvider>, NetError> {
    let opts = ResolverOpts::default();
    let builder = TokioResolver::builder_tokio()?.with_options(opts);

    Ok(builder.build()?)
}
