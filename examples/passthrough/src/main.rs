//! Runs a program in AppBox with no hooks at all: every syscall and trap is passed through to the
//! host as-is. The simplest possible embedder, for checking that the engine alone can run a
//! given (possibly large and complex) program.

use clap::Parser;

use appbox::guest::{Guest, Program, ThreadingModel};

#[derive(Parser)]
pub struct Args {
    #[clap(flatten)]
    pub verbose: clap_verbosity_flag::Verbosity,

    /// Have guest threads take turns on one vCPU, rather than each running on a vCPU of its own,
    /// all at once.
    #[clap(long)]
    pub time_shared: bool,

    /// Target executable and its arguments (all of them, even ones that look like this
    /// program's own)
    #[clap(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    env_logger::Builder::new()
        .filter_level(args.verbose.log_level_filter())
        .init();

    let program = appbox::guest::prepare()?.unwrap_or_else(|| {
        // The guest gets our environment, less what AppBox itself uses.
        let envp = std::env::vars()
            .filter(|(k, _)| !k.starts_with("APPBOX_"))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        Program::new(&args.command[0], args.command.clone(), envp)
    });

    let threading = if args.time_shared {
        ThreadingModel::TimeShared
    } else {
        ThreadingModel::Parallel
    };
    let end = Guest::builder(program).threading(threading).run()?;
    end.end_process()
}
