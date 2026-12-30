//! NekoChannelProject — channel synchronization (design §5).

pub mod merkle;
pub mod sync;

pub use merkle::{bucket_of, bucket_range, MerkleTree};
pub use sync::{
    apply_get_data_response, advance_watermark, build_get_data_request, build_merkle_response,
    build_sync_request, build_sync_response, channel_root, missing_from_merkle, missing_ids,
    watermark,
};
