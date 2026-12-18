test:
    for t in tests/*.py; do python3 -B "$t" || exit 1; done
    for t in tests/*.sh; do bash "$t" || exit 1; done

check: test
    nix flake check
