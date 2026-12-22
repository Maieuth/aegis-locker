/**
 * Aegis · par Artémis Security (Extension Manifest V3)
 * Service Worker d'arrière-plan :
 * - Aucun état en variable globale (persistance uniquement via chrome.storage et chrome.alarms).
 * - Utilise exclusivement async/await dans les écouteurs asynchrones.
 */
'use strict';

const SESSION_KEY = 'aegis_ext_session_v1';
const SERVER_SESSION_KEY = 'aegis_ext_server_v1';
const AUTOLOCK_ALARM = 'aegis_ext_autolock';

async function setBadgeUnlocked(unlocked) {
  try {
    if (unlocked) {
      await chrome.action.setBadgeText({ text: 'ON' });
      await chrome.action.setBadgeBackgroundColor({ color: '#047857' });
      if (chrome.action.setBadgeTextColor) {
        await chrome.action.setBadgeTextColor({ color: '#FFFFFF' });
      }
    } else {
      await chrome.action.setBadgeText({ text: '' });
    }
  } catch (_err) {
    // API badge indisponible
  }
}

async function lockSession() {
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.remove([SESSION_KEY, SERVER_SESSION_KEY]);
    }
    await chrome.alarms.clear(AUTOLOCK_ALARM);
  } finally {
    await setBadgeUnlocked(false);
  }
}

async function scheduleAutoLock(minutes) {
  const delayMinutes = Math.max(1, Math.min(60, Number(minutes) || 5));
  await chrome.alarms.clear(AUTOLOCK_ALARM);
  chrome.alarms.create(AUTOLOCK_ALARM, { delayInMinutes: delayMinutes });
  await setBadgeUnlocked(true);
}

chrome.runtime.onInstalled.addListener(async () => {
  await setBadgeUnlocked(false);
});

chrome.runtime.onStartup.addListener(async () => {
  await lockSession();
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm && alarm.name === AUTOLOCK_ALARM) {
    await lockSession();
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') {
    return false;
  }

  if (message.type === 'AEGIS_SCHEDULE_AUTOLOCK') {
    (async () => {
      try {
        await scheduleAutoLock(message.minutes);
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
    })();
    return true;
  }

  if (message.type === 'AEGIS_LOCK_NOW') {
    (async () => {
      try {
        await lockSession();
        sendResponse({ ok: true });
      } catch (err) {
        sendResponse({ ok: false, error: err.message });
      }
    })();
    return true;
  }

  return false;
});
