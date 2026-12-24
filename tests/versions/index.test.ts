import * as assert from "node:assert/strict";
import { test } from "node:test";
import {
  applyProfileOverrides,
  formatVersionList,
  getVersionProfile,
  isSwitch2CompatMainBase,
  resolveRuntimeProfile,
  resolveVersionId,
  resolveVersionProfile,
  resolveVersionSelector,
  V304_PROFILE,
  V305_PROFILE,
  V400_PROFILE,
  V401_PROFILE
} from "../../src/versions/index.ts";

test("version registry resolves all ids and aliases, accepts auto selector and rejects unknown ids", () => {
  for (const input of ["3.0.4", "v304", "304", "v3.0.4", "V304"]) {
    assert.equal(resolveVersionProfile(input).id, "3.0.4");
    assert.equal(resolveVersionId(input), "3.0.4");
  }
  for (const input of ["3.0.5", "v305", "305", "v3.0.5", "V305"]) {
    assert.equal(resolveVersionProfile(input).id, "3.0.5");
    assert.equal(resolveVersionId(input), "3.0.5");
  }
  for (const input of ["4.0.0", "v400", "400", "v4.0.0", "V400"]) {
    assert.equal(resolveVersionProfile(input).id, "4.0.0");
    assert.equal(resolveVersionId(input), "4.0.0");
  }
  for (const input of ["4.0.1", "v401", "401", "v4.0.1", "V401"]) {
    assert.equal(resolveVersionProfile(input).id, "4.0.1");
    assert.equal(resolveVersionId(input), "4.0.1");
  }
  assert.equal(getVersionProfile("3.0.4"), V304_PROFILE);
  assert.equal(getVersionProfile("3.0.5"), V305_PROFILE);
  assert.equal(getVersionProfile("4.0.0"), V400_PROFILE);
  assert.equal(getVersionProfile("4.0.1"), V401_PROFILE);

  assert.equal(resolveVersionSelector("auto"), "auto");
  assert.equal(resolveVersionSelector(" AUTO "), "auto");
  assert.equal(resolveVersionSelector("v401"), "4.0.1");
  assert.equal(resolveVersionSelector("V305"), "3.0.5");
  assert.throws(() => resolveVersionProfile("auto"), /version selector, not a concrete/);
  assert.throws(() => resolveVersionId("auto"), /version selector, not a concrete/);
  assert.throws(() => resolveVersionSelector("3.0.3"), /Unknown version profile/);
  assert.throws(() => resolveVersionProfile("3.0.3"), /Unknown version profile/);
  assert.throws(() => resolveVersionProfile("1.0.0"), /Unknown version profile/);
  assert.throws(() => resolveVersionProfile(""), /Unknown version profile/);

  const list = formatVersionList();
  assert.doesNotMatch(list, /1\.0\.0/);
  assert.match(list, /3\.0\.4/);
  assert.match(list, /3\.0\.5/);
  assert.match(list, /4\.0\.0/);
  assert.match(list, /4\.0\.1/);
  assert.match(list, /0x560/);
  assert.match(list, /0x580/);
  assert.match(list, /0x620/);
  assert.match(list, /auto/);
  assert.match(list, /probe/);
  assert.match(list, /unified/);
});

test("Switch 2 BC main-base layout selects the compat sdk delta", () => {
  assert.equal(isSwitch2CompatMainBase(0x301f805000n), true);
  assert.equal(isSwitch2CompatMainBase(0x3fc205000n), true);
  assert.equal(isSwitch2CompatMainBase(0x08504000n), false);
  assert.equal(isSwitch2CompatMainBase(0x71aec04000n), false);

  const v305 = resolveRuntimeProfile(V305_PROFILE, 0x301f805000n);
  assert.equal(v305.sdkBaseFromMain, 0xf3e0000);
  assert.equal(v305.offsets.showApplicationError, 0xf4fa770);
  assert.equal(V305_PROFILE.sdkBaseFromMain, 0x1a49000);
  assert.equal(V305_PROFILE.offsets.showApplicationError, 0x1b63770);

  const v305Native = resolveRuntimeProfile(V305_PROFILE, 0x08504000n);
  assert.equal(v305Native, V305_PROFILE);

  const v401 = resolveRuntimeProfile(V401_PROFILE, 0x301f805000n);
  assert.equal(v401.sdkBaseFromMain, 0x1a4e000 + 0xd997000);
  assert.equal(v401.offsets.showApplicationError, 0xf3e5000 + 0x11a770);
});

test("diagnostic profile overrides clone offsets without mutating the registry", () => {
  const v3 = applyProfileOverrides(V304_PROFILE, { scratchOffset: 0x12a0000n });
  assert.equal(v3.offsets.scratch, 0x12a0000);
  assert.equal(v3.sdkBaseFromMain, V304_PROFILE.sdkBaseFromMain);
  assert.equal(v3.offsets.showApplicationError, V304_PROFILE.offsets.showApplicationError);
  assert.equal(V304_PROFILE.offsets.scratch, 0x129b000);

  const v4 = applyProfileOverrides(V401_PROFILE, { sdkDelta: 0x1a49000n });
  assert.equal(v4.sdkBaseFromMain, 0x1a49000);
  assert.equal(v4.offsets.showApplicationError, 0x1a49000 + 0x11a770);
  assert.equal(v4.offsets.showApplicationError, 0x1b63770);
  assert.equal(V401_PROFILE.sdkBaseFromMain, 0x1a4e000);
  assert.equal(V401_PROFILE.offsets.showApplicationError, 0x1b68770);

  const both = applyProfileOverrides(V304_PROFILE, { scratchOffset: 0x12a0000n, sdkDelta: 0x1a4e000n });
  assert.equal(both.offsets.scratch, 0x12a0000);
  assert.equal(both.offsets.showApplicationError, 0x1b68770);
  assert.equal(applyProfileOverrides(V304_PROFILE, {}), V304_PROFILE);
});
