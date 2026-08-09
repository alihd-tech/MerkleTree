use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash::hashv;
use anchor_spl::token::{self, Mint, Token, TokenAccount, Transfer};

declare_id!("AirdRPFmzVKQhKcJmLbEE1oJ7wBTsUJZ8RM2VkZ4Fq7T");

/// Merkle-claim distributor for one finalized epoch.
///
/// One deployment serves every epoch: each epoch gets its own `Distributor`
/// PDA, keyed by (mint, epoch_id), holding its own vault and root.
///
/// What this program does NOT do is as deliberate as what it does:
///
///   - It never computes an allocation. Scoring happens off-chain and is
///     committed to as a merkle root *before* any claim opens. This program's
///     only job is to make that commitment binding.
///   - It cannot be pointed at a different root once initialized. There is no
///     `set_root`. An epoch's allocations are fixed the moment it is created.
///   - It does not check whether a recipient sold. That check is unenforceable
///     on-chain (transfer tokens in, claim, transfer out) and would penalise
///     exactly the LP behaviour the scoring model pays a premium for.
///
/// The authority can do two things and only two: create an epoch, and reclaim
/// what nobody claimed after the window shuts. It cannot touch a live vest.
#[program]
pub mod airdrop_distributor {
    use super::*;

    /// Creates the distributor and its vault for one epoch.
    ///
    /// Funding is a separate, ordinary token transfer into `vault` — keeping it
    /// outside this instruction means the vault balance is something anyone can
    /// verify against `total_allocated` before trusting the epoch.
    pub fn initialize(
        ctx: Context<Initialize>,
        epoch_id: u64,
        root: [u8; 32],
        total_allocated: u64,
        vest_start: i64,
        vest_duration: i64,
        claim_window: i64,
    ) -> Result<()> {
        require!(root != [0u8; 32], DistributorError::EmptyRoot);
        require!(total_allocated > 0, DistributorError::EmptyAllocation);
        require!(vest_duration >= 0, DistributorError::NegativeDuration);
        require!(claim_window > 0, DistributorError::NegativeDuration);

        let distributor = &mut ctx.accounts.distributor;
        distributor.authority = ctx.accounts.authority.key();
        distributor.mint = ctx.accounts.mint.key();
        distributor.vault = ctx.accounts.vault.key();
        distributor.root = root;
        distributor.epoch_id = epoch_id;
        distributor.total_allocated = total_allocated;
        distributor.total_claimed = 0;
        distributor.vest_start = vest_start;
        distributor.vest_duration = vest_duration;
        // The window governs the *first* claim only; see `claim`.
        distributor.claim_deadline = vest_start
            .checked_add(claim_window)
            .ok_or(DistributorError::MathOverflow)?;
        distributor.clawback_done = false;
        distributor.bump = ctx.bumps.distributor;

        emit!(EpochInitialized {
            epoch_id,
            mint: distributor.mint,
            root,
            total_allocated,
            vest_start,
            vest_duration,
            claim_deadline: distributor.claim_deadline,
        });

        Ok(())
    }

    /// Claims everything vested so far, up to `amount`.
    ///
    /// `amount` is the recipient's *total* epoch allocation — the value that was
    /// hashed into the leaf — not the amount they want now. How much actually
    /// moves is derived from the vest curve, so a caller cannot request more by
    /// asking for more.
    pub fn claim(ctx: Context<Claim>, amount: u64, proof: Vec<[u8; 32]>) -> Result<()> {
        let distributor = &ctx.accounts.distributor;
        let claimant = ctx.accounts.claimant.key();
        let now = Clock::get()?.unix_timestamp;

        // Bound the proof so a huge vector cannot be used to burn compute. 32
        // levels is 4.29 billion leaves.
        require!(proof.len() <= 32, DistributorError::ProofTooLong);

        let leaf = hashv(&[
            &[0x00],
            &distributor.epoch_id.to_le_bytes(),
            claimant.as_ref(),
            &amount.to_le_bytes(),
        ])
        .to_bytes();

        require!(
            verify_proof(&proof, &distributor.root, leaf),
            DistributorError::InvalidProof
        );

        let status = &mut ctx.accounts.claim_status;

        // The deadline gates engagement, not completion: once a recipient has
        // claimed once, the rest of their vest keeps streaming past it. The
        // window exists to return genuinely abandoned allocations, not to strand
        // someone who claimed on day one and came back later.
        if status.first_claim_at == 0 {
            require!(
                now <= distributor.claim_deadline,
                DistributorError::ClaimWindowClosed
            );
            status.distributor = distributor.key();
            status.claimant = claimant;
            status.first_claim_at = now;
            status.bump = ctx.bumps.claim_status;
        } else {
            // A PDA is per (distributor, claimant), so this can only ever be the
            // same claimant. Checked anyway: it costs one compare, and the cost
            // of being wrong is somebody else's tokens.
            require_keys_eq!(status.claimant, claimant, DistributorError::ClaimantMismatch);
        }

        let vested = vested_amount(amount, distributor.vest_start, distributor.vest_duration, now)?;
        let claimable = vested.saturating_sub(status.claimed);
        require!(claimable > 0, DistributorError::NothingToClaim);

        // Cannot exceed what this epoch committed to, even if a root were
        // somehow constructed whose leaves oversubscribe the vault.
        let new_total = distributor
            .total_claimed
            .checked_add(claimable)
            .ok_or(DistributorError::MathOverflow)?;
        require!(
            new_total <= distributor.total_allocated,
            DistributorError::ExceedsAllocation
        );

        let mint_key = distributor.mint;
        let epoch_bytes = distributor.epoch_id.to_le_bytes();
        let signer_seeds: &[&[&[u8]]] = &[&[
            b"distributor",
            mint_key.as_ref(),
            epoch_bytes.as_ref(),
            &[distributor.bump],
        ]];

        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.distributor.to_account_info(),
                },
                signer_seeds,
            ),
            claimable,
        )?;

        status.claimed = status
            .claimed
            .checked_add(claimable)
            .ok_or(DistributorError::MathOverflow)?;

        let distributor = &mut ctx.accounts.distributor;
        distributor.total_claimed = new_total;

        emit!(Claimed {
            epoch_id: distributor.epoch_id,
            claimant,
            amount: claimable,
            total_claimed: status.claimed,
            allocation: amount,
        });

        Ok(())
    }

    /// Returns whatever is left in the vault to the authority.
    ///
    /// Only after every vest that could still be running has finished — the
    /// deadline alone is not enough, because someone who claimed on the last day
    /// of the window still has a full vest ahead of them.
    pub fn clawback(ctx: Context<Clawback>) -> Result<()> {
        let distributor = &ctx.accounts.distributor;
        let now = Clock::get()?.unix_timestamp;

        let last_possible_vest_end = distributor
            .claim_deadline
            .checked_add(distributor.vest_duration)
            .ok_or(DistributorError::MathOverflow)?;

        require!(
            now > last_possible_vest_end,
            DistributorError::ClawbackTooEarly
        );
        require!(!distributor.clawback_done, DistributorError::AlreadyClawedBack);

        let remaining = ctx.accounts.vault.amount;
        require!(remaining > 0, DistributorError::NothingToClaim);

        let mint_key = distributor.mint;
        let epoch_bytes = distributor.epoch_id.to_le_bytes();
        let signer_seeds: &[&[&[u8]]] = &[&[
            b"distributor",
            mint_key.as_ref(),
            epoch_bytes.as_ref(),
            &[distributor.bump],
        ]];

        token::transfer(
            CpiContext::new_with_signer(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.vault.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.distributor.to_account_info(),
                },
                signer_seeds,
            ),
            remaining,
        )?;

        let distributor = &mut ctx.accounts.distributor;
        distributor.clawback_done = true;

        emit!(ClawedBack {
            epoch_id: distributor.epoch_id,
            amount: remaining,
        });

        Ok(())
    }
}

/* ------------------------------------------------------------------ *
 * Pure helpers
 * ------------------------------------------------------------------ */

/// Sorted-pair merkle verification.
///
/// Sorting each pair means a proof carries no left/right flags, and the 0x01
/// prefix keeps an internal node from ever being replayed as a leaf (which is
/// prefixed 0x00). This mirrors `server/utils/airdrop/merkle.ts` byte for byte;
/// the two must be changed together or every proof stops verifying.
fn verify_proof(proof: &[[u8; 32]], root: &[u8; 32], leaf: [u8; 32]) -> bool {
    let mut computed = leaf;

    for sibling in proof {
        computed = if computed <= *sibling {
            hashv(&[&[0x01], &computed, sibling]).to_bytes()
        } else {
            hashv(&[&[0x01], sibling, &computed]).to_bytes()
        };
    }

    computed == *root
}

/// Linear vest. Widened to u128 for the multiply: `allocation * elapsed`
/// overflows u64 for realistic token amounts within days.
fn vested_amount(allocation: u64, start: i64, duration: i64, now: i64) -> Result<u64> {
    if duration <= 0 {
        return Ok(allocation);
    }
    if now <= start {
        return Ok(0);
    }

    let elapsed = now.checked_sub(start).ok_or(DistributorError::MathOverflow)? as u128;
    let duration = duration as u128;

    if elapsed >= duration {
        return Ok(allocation);
    }

    let vested = (allocation as u128)
        .checked_mul(elapsed)
        .ok_or(DistributorError::MathOverflow)?
        / duration;

    Ok(vested as u64)
}

/* ------------------------------------------------------------------ *
 * Accounts
 * ------------------------------------------------------------------ */

#[derive(Accounts)]
#[instruction(epoch_id: u64)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,

    #[account(
        init,
        payer = authority,
        space = Distributor::SPACE,
        seeds = [b"distributor", mint.key().as_ref(), &epoch_id.to_le_bytes()],
        bump
    )]
    pub distributor: Account<'info, Distributor>,

    #[account(
        init,
        payer = authority,
        seeds = [b"vault", distributor.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = distributor
    )]
    pub vault: Account<'info, TokenAccount>,

    pub mint: Account<'info, Mint>,
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct Claim<'info> {
    #[account(mut)]
    pub claimant: Signer<'info>,

    #[account(
        mut,
        seeds = [b"distributor", distributor.mint.as_ref(), &distributor.epoch_id.to_le_bytes()],
        bump = distributor.bump
    )]
    pub distributor: Account<'info, Distributor>,

    /// Created on first claim, reused afterwards. Being a PDA of
    /// (distributor, claimant) is what makes double-claiming impossible: there
    /// is exactly one of these per recipient per epoch.
    #[account(
        init_if_needed,
        payer = claimant,
        space = ClaimStatus::SPACE,
        seeds = [b"claim", distributor.key().as_ref(), claimant.key().as_ref()],
        bump
    )]
    pub claim_status: Account<'info, ClaimStatus>,

    #[account(
        mut,
        seeds = [b"vault", distributor.key().as_ref()],
        bump,
        constraint = vault.mint == distributor.mint @ DistributorError::MintMismatch
    )]
    pub vault: Account<'info, TokenAccount>,

    /// Must belong to the signer: otherwise a claimant could redirect their own
    /// vest to an arbitrary account, which is harmless — but it would also let a
    /// third party pay for and trigger someone's claim into a wallet of their
    /// choosing if `claimant` were ever relaxed to a non-signer.
    #[account(
        mut,
        constraint = destination.owner == claimant.key() @ DistributorError::DestinationNotOwned,
        constraint = destination.mint == distributor.mint @ DistributorError::MintMismatch
    )]
    pub destination: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Clawback<'info> {
    #[account(mut, address = distributor.authority @ DistributorError::Unauthorized)]
    pub authority: Signer<'info>,

    #[account(
        mut,
        seeds = [b"distributor", distributor.mint.as_ref(), &distributor.epoch_id.to_le_bytes()],
        bump = distributor.bump
    )]
    pub distributor: Account<'info, Distributor>,

    #[account(
        mut,
        seeds = [b"vault", distributor.key().as_ref()],
        bump
    )]
    pub vault: Account<'info, TokenAccount>,

    #[account(
        mut,
        constraint = destination.mint == distributor.mint @ DistributorError::MintMismatch
    )]
    pub destination: Account<'info, TokenAccount>,

    pub token_program: Program<'info, Token>,
}

/* ------------------------------------------------------------------ *
 * State
 * ------------------------------------------------------------------ */

#[account]
pub struct Distributor {
    pub authority: Pubkey,
    pub mint: Pubkey,
    pub vault: Pubkey,
    pub root: [u8; 32],
    pub epoch_id: u64,
    pub total_allocated: u64,
    pub total_claimed: u64,
    pub vest_start: i64,
    pub vest_duration: i64,
    pub claim_deadline: i64,
    pub clawback_done: bool,
    pub bump: u8,
}

impl Distributor {
    // 8 discriminator + 32*3 pubkeys + 32 root + 8*6 numbers + 1 bool + 1 bump
    pub const SPACE: usize = 8 + 96 + 32 + 48 + 1 + 1;
}

/// Per (distributor, claimant). Its existence as a PDA is what makes
/// double-claiming impossible.
///
/// `distributor` is stored as well as being a seed: a seed is not readable from
/// account data, and the indexer needs to filter these by epoch with a memcmp
/// rather than deriving a PDA per wallet per epoch.
#[account]
pub struct ClaimStatus {
    pub distributor: Pubkey,
    pub claimant: Pubkey,
    pub claimed: u64,
    pub first_claim_at: i64,
    pub bump: u8,
}

impl ClaimStatus {
    // 8 discriminator + 32 distributor + 32 claimant + 8 + 8 + 1
    pub const SPACE: usize = 8 + 32 + 32 + 8 + 8 + 1;

    /// Byte offsets into the account, for off-chain memcmp filters.
    pub const DISTRIBUTOR_OFFSET: usize = 8;
    pub const CLAIMANT_OFFSET: usize = 40;
}

/* ------------------------------------------------------------------ *
 * Events — the server reads these to keep its view in step with chain
 * ------------------------------------------------------------------ */

#[event]
pub struct EpochInitialized {
    pub epoch_id: u64,
    pub mint: Pubkey,
    pub root: [u8; 32],
    pub total_allocated: u64,
    pub vest_start: i64,
    pub vest_duration: i64,
    pub claim_deadline: i64,
}

#[event]
pub struct Claimed {
    pub epoch_id: u64,
    pub claimant: Pubkey,
    pub amount: u64,
    pub total_claimed: u64,
    pub allocation: u64,
}

#[event]
pub struct ClawedBack {
    pub epoch_id: u64,
    pub amount: u64,
}

/* ------------------------------------------------------------------ *
 * Errors
 * ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ *
 * Cross-language conformance
 * ------------------------------------------------------------------ */

#[cfg(test)]
mod tests {
    use super::*;

    /// Vectors produced by `server/utils/airdrop/merkle.ts`.
    ///
    /// This is the seam where the whole design can fail silently: if the two
    /// implementations disagree by one byte, every root still publishes, every
    /// proof still looks well-formed, and every claim reverts. Pinning real
    /// output from the TypeScript side is the only way to catch a drift the
    /// moment it is introduced rather than on launch day.
    const EPOCH: u64 = 7;

    // "airBrxhJ1bneMaiovyKG4QeKcN6V6bhDSWvCE8c5MWW"
    const AIR: Pubkey = Pubkey::new_from_array([
        0x08, 0xa3, 0x7c, 0x04, 0xc1, 0xbd, 0xaa, 0xb5, 0x82, 0x70, 0xa9, 0x1f, 0xf8, 0xa4, 0x13,
        0x65, 0x86, 0xb2, 0x3a, 0x54, 0x9d, 0xb5, 0x15, 0x4f, 0x20, 0xd0, 0x52, 0x57, 0x25, 0xba,
        0x66, 0x6f,
    ]);

    fn leaf_of(epoch: u64, who: &Pubkey, amount: u64) -> [u8; 32] {
        hashv(&[
            &[0x00],
            &epoch.to_le_bytes(),
            who.as_ref(),
            &amount.to_le_bytes(),
        ])
        .to_bytes()
    }

    #[test]
    fn leaf_matches_typescript() {
        let expected =
            hex_literal("05606f8c01a0eadb24f6eb88e76a6a6f3cf7d2032e3f2072c40858b4c6f33e43");
        assert_eq!(leaf_of(EPOCH, &AIR, 1_000_000), expected);
    }

    #[test]
    fn proof_verifies_against_typescript_root() {
        let root = hex_literal("ff982a65037cb2007f8d389f29be387332bf5585db632bf02cfae8cb884d1882");
        let proof = [
            hex_literal("eee4804516781db393d44b03ed87ad506cbaa02082a2e85a99d7694cbe431362"),
            hex_literal("1779bea46076664d7939fcbcac3219cad7afc5a149c7f08a95ffb1e59a109ffc"),
        ];

        assert!(verify_proof(&proof, &root, leaf_of(EPOCH, &AIR, 1_000_000)));
    }

    #[test]
    fn wrong_amount_is_rejected() {
        let root = hex_literal("ff982a65037cb2007f8d389f29be387332bf5585db632bf02cfae8cb884d1882");
        let proof = [
            hex_literal("eee4804516781db393d44b03ed87ad506cbaa02082a2e85a99d7694cbe431362"),
            hex_literal("1779bea46076664d7939fcbcac3219cad7afc5a149c7f08a95ffb1e59a109ffc"),
        ];

        // One base unit more than the leaf committed to.
        assert!(!verify_proof(&proof, &root, leaf_of(EPOCH, &AIR, 1_000_001)));
    }

    #[test]
    fn vesting_is_linear_and_clamped() {
        assert_eq!(vested_amount(1_000, 0, 100, -5).unwrap(), 0);
        assert_eq!(vested_amount(1_000, 0, 100, 0).unwrap(), 0);
        assert_eq!(vested_amount(1_000, 0, 100, 50).unwrap(), 500);
        assert_eq!(vested_amount(1_000, 0, 100, 100).unwrap(), 1_000);
        assert_eq!(vested_amount(1_000, 0, 100, 10_000).unwrap(), 1_000);
        // A zero duration means "already fully vested", not "divide by zero".
        assert_eq!(vested_amount(1_000, 0, 0, 0).unwrap(), 1_000);
        // The u128 widening: this overflows u64 if the multiply is done in u64.
        assert_eq!(
            vested_amount(u64::MAX, 0, 1_000, 500).unwrap(),
            u64::MAX / 2
        );
    }

    fn hex_literal(value: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
}

#[error_code]
pub enum DistributorError {
    #[msg("Merkle root cannot be empty")]
    EmptyRoot,
    #[msg("Total allocation must be greater than zero")]
    EmptyAllocation,
    #[msg("Durations must not be negative")]
    NegativeDuration,
    #[msg("Merkle proof is longer than the maximum supported depth")]
    ProofTooLong,
    #[msg("Merkle proof does not verify against this epoch's root")]
    InvalidProof,
    #[msg("The claim window closed before this wallet claimed anything")]
    ClaimWindowClosed,
    #[msg("Nothing is currently claimable")]
    NothingToClaim,
    #[msg("Claim would exceed the epoch's total allocation")]
    ExceedsAllocation,
    #[msg("Claim status belongs to a different wallet")]
    ClaimantMismatch,
    #[msg("Destination token account is not owned by the claimant")]
    DestinationNotOwned,
    #[msg("Token account mint does not match the distributor")]
    MintMismatch,
    #[msg("Clawback is only allowed once every vest could have finished")]
    ClawbackTooEarly,
    #[msg("This epoch has already been clawed back")]
    AlreadyClawedBack,
    #[msg("Only the distributor authority may do this")]
    Unauthorized,
    #[msg("Arithmetic overflow")]
    MathOverflow,
}
