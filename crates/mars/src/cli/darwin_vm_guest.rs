use anyhow::Result;
use clap::Args;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub(super) struct DarwinVmGuestArgs {
    #[arg(long, value_name = "PATH")]
    pub(super) seed_disk: PathBuf,
}

impl DarwinVmGuestArgs {
    pub(super) fn run(self) -> Result<()> {
        crate::darwin_vm::guest_agent::run_guest_agent_entrypoint(&self.seed_disk)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        gate_repository_state_selection, route_literal_instruction_args, Cli, Command,
    };
    use clap::{error::ErrorKind, Parser};
    use std::path::Path;

    const ARGS: [&str; 4] = [
        "mars",
        "darwin-vm-guest",
        "--seed-disk",
        "/run/cred/mars-seed",
    ];

    #[test]
    fn explicit_command_bypasses_literal_routing() {
        assert_eq!(route_literal_instruction_args(ARGS), ARGS);
    }

    #[test]
    fn parses_seed_path_without_repository_admission() -> anyhow::Result<()> {
        let cli = Cli::try_parse_from(ARGS)?;
        assert!(gate_repository_state_selection(&cli.matches, None)?.is_none());
        let Command::DarwinVmGuest(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.seed_disk, Path::new(ARGS[3]));
        Ok(())
    }

    #[test]
    fn requires_seed_disk() {
        assert_eq!(
            Cli::try_parse_from(&ARGS[..2]).unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn rejects_unknown_flags() {
        let args = ARGS.into_iter().chain(["--unknown"]);
        assert_eq!(
            Cli::try_parse_from(args).unwrap_err().kind(),
            ErrorKind::UnknownArgument
        );
    }
}
