# G3.12 referee correction to G3.11_REFEREE

Old statement withdrawn: known-X multi-target could reduce about 2^512 by a factor of at most 256 to about 2^504.

Why wrong: under canonical v1.1 each slot has its own `ctx_i = HBIND_H512 || BE16(i)` and its own `slot_nonce_i`; therefore each candidate K_pad/K_raw must be checked against R distinct Pad/tag functions. If R target keys are uniformly distributed among N candidates, the first hit in a random candidate ordering has expected index (N+1)/(R+1), but each candidate costs R Pad/HMAC evaluations to test all slots. The expected total is R*N/(R+1) = Theta(N), not N/R. Equivalently, with total budget Q evaluations across all slots, the per-slot budget is q=Q/R, and union bound success is at most R*q/N = Q/N up to the standard collision factor. No effective N-fold speed-up is known. Only a non-canonical design sharing one verification function/context across slots could expose such a factor.

Actions taken:
- G3.11_H512_COMPARISON.md updated by its author (final hash ee736c82d37e729c47ab1a007d95fb793397b40fb7a2eac6efeb3c2b20ffe7e8).
- G3.12_H512_GAME.md and G3.12_H512_ATTACKS.md explicitly retract the old bound.
- G3.11_REFEREE.md updated by the referee to retract the old text and record this correction; final hash 8c31f11c038acbcee956e49f8a918f57c6fd17d9be8d3fb127d9fe76f3689c19.
- Re-run G3.12 attack toy is preserved under g312_referee; its R=256 toy mean Pad evaluations is about 4354 out of N=4096 (single-R mean sample 2972.5 with high variance; theoretical single-slot mean ~N/2), consistent with Theta(N), not N/R.

This changes no trust boundary or G4 verdict; it corrects an excessively optimistic attack-cost statement.
