'use strict';

const SCHEMA = 'com.zeroxjf.cyanide.cylinder-oracle-agent';
const PREFS_SUITE = 'com.ryannair05.cylinderremade';
const PREFS_NOTIFICATION = 'com.ryannair05.cylinderremade/settingsChanged';
const EFFECT_KEYS = ['enabled', 'randomized', 'effect'];

let prepared = null;

function number(value) {
  return Number(value);
}

function point(value) {
  return [number(value[0]), number(value[1])];
}

function rect(value) {
  return [point(value[0]), point(value[1])];
}

function transform(value) {
  const result = [];
  for (let index = 0; index < 16; index += 1) {
    result.push(number(value[index]));
  }
  return result;
}

function nsArray(value) {
  const result = [];
  if (value === null || value === undefined || value.isNull?.()) {
    return result;
  }
  const count = number(value.count());
  for (let index = 0; index < count; index += 1) {
    result.push(value.objectAtIndex_(index));
  }
  return result;
}

function strings(value) {
  return nsArray(value).map(item => item.toString());
}

function onMain(callback) {
  return new Promise((resolve, reject) => {
    ObjC.schedule(ObjC.mainQueue, () => {
      try {
        resolve(callback());
      } catch (error) {
        reject(new Error(error.stack || error.toString()));
      }
    });
  });
}

function sysctlString(name) {
  const sysctlbyname = new NativeFunction(
    Module.getGlobalExportByName('sysctlbyname'),
    'int',
    ['pointer', 'pointer', 'pointer', 'pointer', 'ulong']
  );
  const key = Memory.allocUtf8String(name);
  const length = Memory.alloc(Process.pointerSize);
  if (Process.pointerSize === 8) {
    length.writeU64(0);
  } else {
    length.writeU32(0);
  }
  if (sysctlbyname(key, NULL, length, NULL, 0) !== 0) {
    throw new Error(`sysctl size query failed for ${name}`);
  }
  const size = Process.pointerSize === 8
    ? number(length.readU64())
    : length.readU32();
  if (size < 1 || size > 4096) {
    throw new Error(`invalid sysctl length ${size} for ${name}`);
  }
  const output = Memory.alloc(size);
  if (sysctlbyname(key, output, length, NULL, 0) !== 0) {
    throw new Error(`sysctl read failed for ${name}`);
  }
  return output.readUtf8String(size - 1);
}

function findRootFolderView() {
  const candidates = ObjC.chooseSync(ObjC.classes.SBRootFolderView);
  const usable = candidates.filter(candidate => {
    const ivars = candidate.$ivars;
    return ivars._scrollView !== undefined &&
      ivars._iconListViews !== undefined &&
      number(ivars._iconListViews.count()) > 0;
  });
  if (usable.length !== 1) {
    throw new Error(
      `expected one usable SBRootFolderView, observed ${usable.length}`
    );
  }
  return usable[0];
}

function context() {
  if (prepared === null) {
    throw new Error('oracle agent has not been prepared');
  }
  return prepared;
}

function currentPages(root) {
  return nsArray(root.$ivars._iconListViews);
}

function preferenceEntryToPlain(entry) {
  const name = entry.objectForKey_('effect');
  const selector = entry.objectForKey_('effectSelector');
  return {
    effect: name === null ? null : name.toString(),
    effectSelector: selector === null ? null : selector.toString(),
  };
}

function preferenceSnapshot() {
  const defaults = ObjC.classes.NSUserDefaults.alloc()
    .initWithSuiteName_(PREFS_SUITE);
  const domain = defaults.persistentDomainForName_(PREFS_SUITE);
  const plain = {};
  if (domain === null) {
    return plain;
  }
  EFFECT_KEYS.forEach(key => {
    const value = domain.objectForKey_(key);
    if (value === null) {
      return;
    }
    if (key === 'effect') {
      plain.effect = nsArray(value).map(preferenceEntryToPlain);
    } else {
      plain[key] = Boolean(value.boolValue());
    }
  });
  return plain;
}

function makeEffects(entries) {
  const array = ObjC.classes.NSMutableArray.array();
  entries.forEach(entry => {
    const dictionary = ObjC.classes.NSMutableDictionary.dictionary();
    dictionary.setObject_forKey_(entry.effect, 'effect');
    dictionary.setObject_forKey_(entry.effectSelector, 'effectSelector');
    array.addObject_(dictionary);
  });
  return array;
}

function postPreferenceNotification() {
  const notifyPost = new NativeFunction(
    Module.getGlobalExportByName('notify_post'),
    'int',
    ['pointer']
  );
  const result = notifyPost(Memory.allocUtf8String(PREFS_NOTIFICATION));
  if (result !== 0) {
    throw new Error(`notify_post failed with ${result}`);
  }
}

function writePreferences(plain) {
  const defaults = ObjC.classes.NSUserDefaults.alloc()
    .initWithSuiteName_(PREFS_SUITE);
  EFFECT_KEYS.forEach(key => {
    if (!Object.prototype.hasOwnProperty.call(plain, key)) {
      defaults.removeObjectForKey_(key);
      return;
    }
    if (key === 'effect') {
      defaults.setObject_forKey_(makeEffects(plain.effect), key);
    } else {
      defaults.setBool_forKey_(plain[key] ? 1 : 0, key);
    }
  });
  if (!defaults.synchronize()) {
    throw new Error('NSUserDefaults synchronize failed');
  }
  postPreferenceNotification();
  return preferenceSnapshot();
}

function setScrollBounds(scrollView, x) {
  const implementation = ObjC.classes.UIView['- setBounds:'].implementation;
  const invoke = new NativeFunction(
    implementation,
    'void',
    ['pointer', 'pointer', 'double', 'double', 'double', 'double']
  );
  const bounds = scrollView.bounds();
  invoke(
    scrollView.handle,
    ObjC.selector('setBounds:'),
    x,
    0,
    number(bounds[1][0]),
    number(bounds[1][1])
  );
}

function layerSnapshot(layer) {
  const presentation = layer.presentationLayer();
  return {
    className: layer.$className,
    position: point(layer.position()),
    anchorPoint: point(layer.anchorPoint()),
    opacity: number(layer.opacity()),
    transform: transform(layer.transform()),
    presentation: presentation === null ? null : {
      position: point(presentation.position()),
      opacity: number(presentation.opacity()),
      transform: transform(presentation.transform()),
    },
    animationKeys: strings(layer.animationKeys()),
    masksToBounds: Boolean(layer.masksToBounds()),
  };
}

function viewSnapshot(view, index) {
  const layer = view.layer();
  return {
    index,
    className: view.$className,
    address: view.handle.toString(),
    frame: rect(view.frame()),
    bounds: rect(view.bounds()),
    center: point(view.center()),
    alpha: number(view.alpha()),
    hidden: Boolean(view.isHidden()),
    layer: layerSnapshot(layer),
  };
}

function pageSnapshot(view, index) {
  const snapshot = viewSnapshot(view, index);
  snapshot.children = nsArray(view.subviews()).map(viewSnapshot);
  return snapshot;
}

function stateSnapshot(label) {
  const active = context();
  const root = active.root;
  const scrollView = active.scrollView;
  return {
    schema: `${SCHEMA}.state`,
    schemaVersion: 1,
    label,
    pid: Process.id,
    contentOffset: point(scrollView.contentOffset()),
    scrollFrame: rect(scrollView.frame()),
    scrollBounds: rect(scrollView.bounds()),
    preferences: preferenceSnapshot(),
    pages: currentPages(root).map(pageSnapshot),
  };
}

function moduleSnapshot(module) {
  return {
    name: module.name,
    path: module.path,
    base: module.base.toString(),
    size: module.size,
  };
}

function restoreTo(preferences, offset) {
  const active = context();
  const restoredPreferences = writePreferences(preferences);
  setScrollBounds(active.scrollView, number(offset[0]));
  active.root.scrollViewDidScroll_(active.scrollView);
  active.root.scrollViewDidEndDecelerating_(active.scrollView);
  const finalState = stateSnapshot('restored');
  const offsetMatches = Math.abs(
    finalState.contentOffset[0] - number(offset[0])
  ) < 0.001 && Math.abs(
    finalState.contentOffset[1] - number(offset[1])
  ) < 0.001;
  const prefsMatch = JSON.stringify(restoredPreferences) ===
    JSON.stringify(preferences);
  prepared = null;
  return {
    schema: `${SCHEMA}.restoration`,
    schemaVersion: 1,
    offsetMatches,
    preferencesMatch: prefsMatch,
    restoredOffset: finalState.contentOffset,
    restoredPreferences,
    success: offsetMatches && prefsMatch,
  };
}

rpc.exports = {
  prepare() {
    return onMain(() => {
      if (prepared !== null) {
        throw new Error('oracle agent is already prepared');
      }
      const root = findRootFolderView();
      const scrollView = root.$ivars._scrollView;
      const pages = currentPages(root);
      const cylinder = Process.enumerateModules()
        .find(module => module.name === 'Cylinder.dylib');
      if (cylinder === undefined) {
        throw new Error('Cylinder.dylib is not loaded in SpringBoard');
      }
      const mainModule = Process.mainModule;
      prepared = {
        root,
        scrollView,
        initialOffset: point(scrollView.contentOffset()),
        initialPreferences: preferenceSnapshot(),
        settledFrames: null,
      };
      return {
        schema: `${SCHEMA}.identity`,
        schemaVersion: 1,
        pid: Process.id,
        processName: Process.mainModule.name,
        arch: Process.arch,
        platform: Process.platform,
        pointerSize: Process.pointerSize,
        machine: sysctlString('hw.machine'),
        product: sysctlString('hw.model'),
        osBuild: sysctlString('kern.osversion'),
        mainModule: moduleSnapshot(mainModule),
        cylinderModule: moduleSnapshot(cylinder),
        initialOffset: prepared.initialOffset,
        initialPreferences: prepared.initialPreferences,
        pageCount: pages.length,
        pageFrames: pages.map(page => rect(page.frame())),
      };
    });
  },

  configure(name, selector) {
    return onMain(() => {
      context();
      const observed = writePreferences({
        enabled: true,
        randomized: false,
        effect: [{effect: name, effectSelector: selector}],
      });
      if (!observed.enabled || observed.randomized ||
          observed.effect.length !== 1 ||
          observed.effect[0].effectSelector !== selector) {
        throw new Error(`effect preference verification failed for ${selector}`);
      }
      return observed;
    });
  },

  settle(anchorIndex) {
    return onMain(() => {
      const active = context();
      const pages = currentPages(active.root);
      if (anchorIndex < 0 || anchorIndex >= pages.length) {
        throw new Error(`anchor index ${anchorIndex} is out of range`);
      }
      const origin = number(pages[anchorIndex].frame()[0][0]);
      setScrollBounds(active.scrollView, origin);
      active.root.scrollViewDidScroll_(active.scrollView);
      active.root.scrollViewDidEndDecelerating_(active.scrollView);
      active.settledFrames = currentPages(active.root).map(page =>
        rect(page.frame())
      );
      return stateSnapshot(`settled-page-${anchorIndex}`);
    });
  },

  drive(anchorIndex, progress, label) {
    return onMain(() => {
      const active = context();
      const pages = currentPages(active.root);
      if (anchorIndex < 0 || anchorIndex >= pages.length) {
        throw new Error(`anchor index ${anchorIndex} is out of range`);
      }
      if (!Number.isFinite(progress) || Math.abs(progress) > 1.5) {
        throw new Error(`invalid progress ${progress}`);
      }
      if (active.settledFrames === null ||
          active.settledFrames.length !== pages.length) {
        throw new Error('drive requires a fresh settled stock-frame snapshot');
      }
      const frame = active.settledFrames[anchorIndex];
      const origin = number(frame[0][0]);
      const width = number(frame[1][0]);
      setScrollBounds(active.scrollView, origin + progress * width);
      active.root.scrollViewDidScroll_(active.scrollView);
      return stateSnapshot(label);
    });
  },

  capture(label) {
    return onMain(() => stateSnapshot(label));
  },

  restore() {
    return onMain(() => {
      const active = context();
      return restoreTo(active.initialPreferences, active.initialOffset);
    });
  },

  restoreto(preferences, offset) {
    return onMain(() => restoreTo(preferences, offset));
  },
};
