test:
    py=$(nix build --no-link --print-out-paths --impure --expr '(import (builtins.getFlake "nixpkgs") { system = builtins.currentSystem; }).python3.withPackages (ps: [ ps.cryptography ])'); for t in tests/*.py; do "$py/bin/python3" -B "$t" || exit 1; done
    for t in tests/*.sh; do bash "$t" || exit 1; done

check: test
    nix flake check
