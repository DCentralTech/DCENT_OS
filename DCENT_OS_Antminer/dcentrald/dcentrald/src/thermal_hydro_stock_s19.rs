//! Exact S19/Gen1 adapter for the retained stock-management worker.
//!
//! Global water inputs are stock PIC minimum/maximum, not physical assignments
//! of addresses48/49. NCT218/chip/pump/interlock evidence is not manufactured.
//! The generic daemon path still refuses: a mining bootstrap must pass its
//! actual shared management owner and independently decoded wire identity.

use super::*;
use dcentrald_hal::platform::stock_s19_hydro_management::{PicFeed, StockHydroPicOwner};
use dcentrald_thermal::hydro_owner::HydroBusErrors;
use dcentrald_thermal::liquid::ChainCooling;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Read-only monitor view of one retained management owner's published pass.
/// This type never opens another device or stamps data with the consumer tick.
pub struct StockS19HydroSource {
    feed: Arc<PicFeed>,
    max_age: Duration,
    census: &'static HydroSensorCensus,
}
impl StockS19HydroSource {
    pub fn new(feed: Arc<PicFeed>, config: &HydroCoolingConfig) -> Result<Self, String> {
        Ok(Self {
            feed,
            max_age: Duration::from_secs(
                config
                    .water_permit_bounds()
                    .tightened()
                    .freshness
                    .max_age_ticks,
            ),
            census: hydro_census_row("am2-s19-hydro").ok_or("missing exact S19 Hydro census")?,
        })
    }
}

fn absent() -> HydroSensorReadings {
    HydroSensorReadings {
        errors: HydroBusErrors {
            per_address: vec![(0x48, 1), (0x49, 1)],
            timeouts: 0,
        },
        ..Default::default()
    }
}

/// Pure last-mile conversion, kept separate so tests cannot manufacture a
/// public HAL pass/issuer. Ages floor original instants to the shared epoch.
fn readings(
    epoch: Instant,
    tick: u64,
    minimum: i16,
    maximum: i16,
    oldest: Instant,
    samples: impl Iterator<Item = (u8, u8, i16, Instant)>,
) -> HydroSensorReadings {
    let stamp = |at: Instant| {
        at.checked_duration_since(epoch)
            .map(|d| d.as_secs())
            .filter(|&s| s <= tick)
    };
    let Some(water_tick) = stamp(oldest) else {
        return absent();
    };
    let mut chains: BTreeMap<u8, Vec<WaterTempSample>> = BTreeMap::new();
    for (chain, _sensor, temp_c, at) in samples {
        let Some(sample_tick) = stamp(at) else {
            return absent();
        };
        chains.entry(chain).or_default().push(WaterTempSample {
            tick: sample_tick,
            temp_c,
        });
    }
    HydroSensorReadings {
        inlet_water: Some(WaterTempSample {
            tick: water_tick,
            temp_c: minimum,
        }),
        outlet_water: Some(WaterTempSample {
            tick: water_tick,
            temp_c: maximum,
        }),
        per_chain: chains
            .into_iter()
            .map(|(chain, pic_c)| ChainCooling {
                chain,
                pic_c,
                chip_max: None,
                board_c: Vec::new(),
            })
            .collect(),
        ..Default::default()
    }
}

impl HydroSensorSource for StockS19HydroSource {
    fn acquire(&mut self, tick: u64) -> HydroSensorReadings {
        let Ok(observation) = self.feed.observe(Instant::now(), self.max_age) else {
            return absent();
        };
        let extrema = observation.extrema();
        readings(
            self.feed.epoch(),
            tick,
            extrema.minimum_c,
            extrema.maximum_c,
            extrema.acquired_at,
            observation
                .samples()
                .map(|s| (s.chain(), s.sensor(), s.integer_celsius(), s.acquired_at())),
        )
    }
    fn declares(&self) -> &'static HydroSensorCensus {
        // This source has no model fallback or generic direct-I2C codec.
        self.census
    }
}

/// Acquisition and policy composition over an already-retained stock owner.
/// Bootstrap/mining keeps the same Arc for its matching management route;
/// this constructor never competes for another mapping/lease.
///
/// Wire identity remains an independent admission input. The shipped machine
/// string comes from topol.conf and cannot supply it. Until actual identity
/// decoding and ASIC/NCT coverage are joined, this does not admit hashing.
pub struct StockS19HydroCooling {
    feed: Arc<PicFeed>,
    owner: HydroCoolingOwner,
}
impl StockS19HydroCooling {
    pub fn new(
        management: Arc<StockHydroPicOwner>,
        declared_medium: Option<CoolingMedium>,
        board_target: &str,
        wire_identity: Option<&str>,
        config: &HydroCoolingConfig,
    ) -> Result<Self, String> {
        Self::compose(management, None, declared_medium, board_target, wire_identity, config)
    }
    /// Reuse the prepower publisher's actual feed, management Arc and epoch.
    /// This does not transfer the sampler's STOP lifecycle or grant missing
    /// NCT/chip coverage, identity or electrical/mining authority.
    pub fn from_feed(
        feed: Arc<PicFeed>,
        declared_medium: Option<CoolingMedium>,
        board_target: &str,
        wire_identity: Option<&str>,
        config: &HydroCoolingConfig,
    ) -> Result<Self, String> {
        Self::compose(feed.owner().clone(), Some(feed), declared_medium, board_target, wire_identity, config)
    }
    fn compose(
        management: Arc<StockHydroPicOwner>,
        existing_feed: Option<Arc<PicFeed>>,
        declared_medium: Option<CoolingMedium>,
        board_target: &str,
        wire_identity: Option<&str>,
        config: &HydroCoolingConfig,
    ) -> Result<Self, String> {
        let admitted = decide_hydro_admission(declared_medium, board_target, wire_identity, config)
            .admitted().ok_or("S19 Hydro cooling admission needs its independent wire identity, medium and operator gate")?;
        if admitted.census.row != "am2-s19-hydro"
            || admitted.census.generation != Some(HydroFeedbackGeneration::Gen1PicTempMinOnly)
            || management.terminal()
        {
            return Err("stock PIC cooling source only serves active exact S19 Hydro/Gen1".into());
        }
        let chains = management.observation().chains().to_vec();
        // Validate admission before constructing a new legacy feed, preserving
        // the old error path's management-owner lifetime. An existing feed is
        // matched by actual Arc identity, never a board-name string.
        let feed = match existing_feed {
            Some(feed) => {
                if !Arc::ptr_eq(feed.owner(), &management) {
                    return Err("S19 Hydro source feed belongs to another management owner".into());
                }
                feed
            }
            None => PicFeed::new(management),
        };
        let source = StockS19HydroSource::new(feed.clone(), config)?;
        let mut owner = HydroCoolingOwner::new(admitted, &chains, config.clone(), Box::new(source))
            .map_err(|e| format!("S19 Hydro cooling owner: {e:?}"))?;
        feed.bind_source_revoker(owner.bind_live_source())?;
        Ok(Self { feed, owner })
    }
    pub fn owner(&self) -> &HydroCoolingOwner {
        &self.owner
    }
    pub fn owner_mut(&mut self) -> &mut HydroCoolingOwner {
        &mut self.owner
    }
    pub fn feed(&self) -> &Arc<PicFeed> {
        &self.feed
    }
    pub fn management(&self) -> &Arc<StockHydroPicOwner> {
        self.feed.owner()
    }
    pub fn now(&self) -> u64 {
        self.feed.epoch().elapsed().as_secs()
    }
    /// Actual async worker acquisition precedes this monitor tick. A failed
    /// read has already revoked the feed, so the same tick consumes None.
    pub async fn tick(&mut self, deadline: Instant) -> HydroOwnerAction {
        if let Err(error) = self.feed.refresh(deadline).await {
            tracing::warn!(%error, "S19 Hydro PIC acquisition failed; monitoring absent channels");
        }
        self.tick_published()
    }
    /// Independent policy cadence while the same external sampler owns IIC
    /// acquisition. This consumes original-aged published data without waiting
    /// on a blocked query or refreshing a cached sample timestamp.
    pub fn tick_published(&mut self) -> HydroOwnerAction {
        let now = self.now();
        self.owner.tick(now)
    }
    pub async fn drain(&self, deadline: Instant) -> Result<(), String> {
        self.feed.drain(deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_global_extrema_and_all_chain_pic_samples_using_original_instants() {
        let epoch = Instant::now();
        let oldest = epoch + Duration::from_millis(1800);
        let values = [
            (0, 0x48, 37, oldest),
            (0, 0x49, 31, epoch + Duration::from_millis(2200)),
            (3, 0x48, 29, epoch + Duration::from_millis(2400)),
            (3, 0x49, 35, epoch + Duration::from_millis(2800)),
        ];
        let first = readings(epoch, 3, 29, 37, oldest, values.into_iter());
        let cached = readings(epoch, 9, 29, 37, oldest, values.into_iter());
        assert_eq!(
            first.inlet_water,
            Some(WaterTempSample {
                tick: 1,
                temp_c: 29
            })
        );
        assert_eq!(
            first.outlet_water,
            Some(WaterTempSample {
                tick: 1,
                temp_c: 37
            })
        );
        assert_eq!(cached.inlet_water, first.inlet_water);
        assert_eq!(cached.outlet_water, first.outlet_water);
        assert_eq!(
            first.per_chain.iter().map(|c| c.chain).collect::<Vec<_>>(),
            vec![0, 3]
        );
        assert_eq!(
            first.per_chain[0].pic_c,
            vec![
                WaterTempSample {
                    tick: 1,
                    temp_c: 37
                },
                WaterTempSample {
                    tick: 2,
                    temp_c: 31
                }
            ]
        );
        assert!(first
            .per_chain
            .iter()
            .all(|c| c.chip_max.is_none() && c.board_c.is_empty()));
        assert!(
            first.flow.is_none() && first.inlet_board.is_none() && first.outlet_board.is_none()
        );
        // The adapter does not infer physical inlet=48 or outlet=49: min is
        // chain3/48, max is chain0/48 in this explicitly injected shape.
    }

    #[test]
    fn rejects_acquisitions_outside_shared_epoch_or_after_monitor_tick() {
        let epoch = Instant::now();
        for at in [
            epoch - Duration::from_millis(1),
            epoch + Duration::from_secs(2),
        ] {
            let value = readings(epoch, 1, 30, 31, at, [(0, 0x48, 30, at)].into_iter());
            assert!(
                value.inlet_water.is_none()
                    && value.outlet_water.is_none()
                    && value.per_chain.is_empty()
            );
        }
        let value = readings(
            epoch,
            1,
            30,
            31,
            epoch,
            [(0, 0x48, 30, epoch + Duration::from_secs(2))].into_iter(),
        );
        assert!(value.inlet_water.is_none() && value.per_chain.is_empty());
    }
}
