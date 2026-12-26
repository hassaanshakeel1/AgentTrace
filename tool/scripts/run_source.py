"""Runs the source version for scripts\\test_exe.ps1, with the same configuration as the packaged program.

python run_source.py sample              analyse the synthetic sample twice and print OK or the problems
python run_source.py cli <arguments>     run the command line; volatility3 is hidden, as the program does not contain it
"""

import sys


def main(mode: str, arguments: list[str]) -> int:
    if mode == "sample":
        from agenttrace import sample

        _path, problems = sample.check_sample()
        print(problems or "OK")
        return 1 if problems else 0
    from agenttrace.parsers import memory

    memory.find_volatility = lambda: None
    from agenttrace import cli

    sys.argv = ["agenttrace", *arguments]
    cli.app()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
