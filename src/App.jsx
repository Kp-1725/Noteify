import { useEffect, useMemo, useState } from "react";
import {
  addDoc,
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from "firebase/firestore";
import {
  browserLocalPersistence,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  sendEmailVerification,
  setPersistence,
  signInWithEmailAndPassword,
  signOut,
  reload,
  updateProfile,
} from "firebase/auth";
import "./App.css";
import logo from "./assets/logo.png";
import GlowPanel from "./components/magic/GlowPanel";
import GridBackground from "./components/magic/GridBackground";
import ShimmerButton from "./components/magic/ShimmerButton";
import { auth, db, isFirebaseReady } from "./lib/firebase";
import {
  decryptText,
  decryptFileAttachment,
  encodeBytes,
  encryptText,
  encryptFile,
  generateNoteKey,
  importNoteKey,
  parseShareHash,
  deriveKeyFromPassKey,
  mixKeys,
  getUserIP,
} from "./lib/crypto";

const TTL_OPTIONS = [
  { label: "15 minutes", value: 15 },
  { label: "1 hour", value: 60 },
  { label: "6 hours", value: 360 },
  { label: "24 hours", value: 1440 },
  { label: "3 days", value: 4320 },
];

const SECURITY_METHODS = [
  "Delete Timer",
  "IP Address Code (Device Lock)",
  "Encryption Logic",
];

const LOCAL_KEYRING_KEY = "cipherdrop_local_keys";
const LOCAL_NOTES_CACHE_PREFIX = "cipherdrop_notes_cache_";
const LOCAL_VIEW_PREFS_PREFIX = "noteify_view_prefs_";
const NOTES_PER_PAGE = 8;

const PASSKEY_STRENGTH_LABELS = ["Very weak", "Weak", "Okay", "Strong"];

function getLocalKeyring() {
  try {
    return JSON.parse(window.localStorage.getItem(LOCAL_KEYRING_KEY) || "{}");
  } catch {
    return {};
  }
}

function saveLocalKey(noteId, encodedKey) {
  const keyring = getLocalKeyring();
  keyring[noteId] = encodedKey;
  window.localStorage.setItem(LOCAL_KEYRING_KEY, JSON.stringify(keyring));
}

function getLocalNotesCacheKey(userUid) {
  return `${LOCAL_NOTES_CACHE_PREFIX}${userUid}`;
}

function getNoteCreatedAtMs(note) {
  if (typeof note?.createdAtMs === "number") {
    return note.createdAtMs;
  }
  return note?.createdAt?.toMillis?.() ?? 0;
}

function getNoteExpiresAtDate(note) {
  if (typeof note?.expiresAtMs === "number") {
    return new Date(note.expiresAtMs);
  }
  return note?.expiresAt?.toDate?.() ?? null;
}

function serializeNoteForCache(note) {
  return {
    id: note.id,
    ownerUid: note.ownerUid,
    title: note.title || "Untitled note",
    ciphertext: note.ciphertext,
    iv: note.iv,
    algo: note.algo || "AES-GCM-256",
    securityMethod: note.securityMethod || SECURITY_METHODS[0],
    requiresPassKey: !!note.requiresPassKey,
    storedIP: note.storedIP || null,
    oneTimeView: !!note.oneTimeView,
    requiresVerifiedEmail: !!note.requiresVerifiedEmail,
    shared: !!note.shared,
    attachment: note.attachment || null,
    createdAtMs: getNoteCreatedAtMs(note),
    expiresAtMs: getNoteExpiresAtDate(note)?.getTime?.() ?? null,
  };
}

function getPasskeyStrength(value) {
  if (!value) {
    return { score: 0, label: "", pct: 0 };
  }

  let score = 0;
  if (value.length >= 8) score += 1;
  if (/[A-Z]/.test(value) && /[a-z]/.test(value)) score += 1;
  if (/\d/.test(value)) score += 1;
  if (/[^A-Za-z0-9]/.test(value)) score += 1;

  const clamped = Math.min(score, 4);
  return {
    score: clamped,
    label: PASSKEY_STRENGTH_LABELS[Math.max(0, clamped - 1)] || "Very weak",
    pct: clamped * 25,
  };
}

function buildNoteSearchText(item) {
  return [
    item.title || "",
    item.securityMethod || "",
    item.algo || "",
    item.requiresPassKey ? "protected passkey" : "",
    item.oneTimeView ? "one-time single-use" : "",
    item.requiresVerifiedEmail ? "verified email" : "",
    item.shared ? "shared" : "",
    item.attachment ? "attachment file" : "",
  ]
    .join(" ")
    .toLowerCase();
}

function getAuthErrorMessage(error) {
  const code = error?.code || "";

  if (code === "auth/invalid-email") {
    return "Enter a valid email address.";
  }

  if (code === "auth/email-already-in-use") {
    return "This email is already registered. Try logging in.";
  }

  if (code === "auth/weak-password") {
    return "Password is too weak. Use at least 6 characters.";
  }

  if (code === "auth/user-not-found" || code === "auth/invalid-credential") {
    return "Account not found or password is incorrect.";
  }

  if (code === "auth/wrong-password") {
    return "Password is incorrect.";
  }

  if (code === "auth/too-many-requests") {
    return "Too many attempts. Please wait and try again.";
  }

  if (code === "auth/network-request-failed") {
    return "Network error. Check your connection and try again.";
  }

  return error?.message || "Authentication failed.";
}

function readLocalNotes(userUid) {
  if (!userUid) {
    return [];
  }

  try {
    const raw = window.localStorage.getItem(getLocalNotesCacheKey(userUid));
    const parsed = JSON.parse(raw || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeLocalNotes(userUid, notesToStore) {
  if (!userUid) {
    return;
  }

  const serializable = notesToStore.map(serializeNoteForCache);
  window.localStorage.setItem(
    getLocalNotesCacheKey(userUid),
    JSON.stringify(serializable),
  );
}

function upsertLocalNote(userUid, note) {
  const existing = readLocalNotes(userUid);
  const next = [
    serializeNoteForCache(note),
    ...existing.filter((item) => item.id !== note.id),
  ];
  writeLocalNotes(userUid, next);
}

function removeLocalNote(userUid, noteId) {
  const existing = readLocalNotes(userUid);
  const next = existing.filter((item) => item.id !== noteId);
  writeLocalNotes(userUid, next);
}

function getViewPrefsKey(userUid) {
  return `${LOCAL_VIEW_PREFS_PREFIX}${userUid}`;
}

function getRelativeDateLabel(date) {
  if (!(date instanceof Date)) {
    return "Earlier";
  }

  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const startGiven = new Date(
    date.getFullYear(),
    date.getMonth(),
    date.getDate(),
  );
  const diffDays = Math.floor(
    (startToday - startGiven) / (24 * 60 * 60 * 1000),
  );

  if (diffDays <= 0) return "Today";
  if (diffDays === 1) return "Yesterday";
  if (diffDays <= 7) return "Last 7 Days";
  return "Earlier";
}

function App() {
  const [screen, setScreen] = useState("landing");
  const [authMode, setAuthMode] = useState("signup");
  const [hash, setHash] = useState(window.location.hash);
  const [user, setUser] = useState(null);
  const [notes, setNotes] = useState([]);
  const [searchTerm, setSearchTerm] = useState("");

  const [form, setForm] = useState({
    username: "",
    email: "",
    password: "",
    confirmPassword: "",
  });

  const [authError, setAuthError] = useState("");
  const [authNotice, setAuthNotice] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [verificationBusy, setVerificationBusy] = useState(false);

  const [noteTitle, setNoteTitle] = useState("");
  const [noteText, setNoteText] = useState("");
  const [noteAttachment, setNoteAttachment] = useState(null);
  const [ttlMinutes, setTtlMinutes] = useState(60);
  const [securityMethod, setSecurityMethod] = useState(SECURITY_METHODS[0]);
  const [passKey, setPassKey] = useState("");
  const [showCreatePassKey, setShowCreatePassKey] = useState(false);
  const [showUnlockPassKey, setShowUnlockPassKey] = useState(false);
  const [oneTimeView, setOneTimeView] = useState(false);
  const [requiresVerifiedEmail, setRequiresVerifiedEmail] = useState(false);
  const [sortMode, setSortMode] = useState("newest");
  const [filterMode, setFilterMode] = useState("all");
  const [lastCreatedNoteId, setLastCreatedNoteId] = useState("");
  const [isCreating, setIsCreating] = useState(false);
  const [isCopyingLink, setIsCopyingLink] = useState(false);
  const [isSigningOut, setIsSigningOut] = useState(false);
  const [isUnlockingNote, setIsUnlockingNote] = useState(false);
  const [isDownloadingText, setIsDownloadingText] = useState(false);
  const [isDownloadingAttachment, setIsDownloadingAttachment] = useState(false);
  const [activeViewNoteId, setActiveViewNoteId] = useState("");
  const [createdLink, setCreatedLink] = useState("");
  const [copied, setCopied] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);

  const [loadState, setLoadState] = useState({
    status: "idle",
    message: "",
    plaintext: "",
    noteId: "",
    ownerUid: "",
    title: "",
    expiresAt: null,
    attachment: null,
  });

  const [isCreatingNewNote, setIsCreatingNewNote] = useState(false);
  const [passKeyPrompt, setPassKeyPrompt] = useState({
    visible: false,
    noteId: "",
    encodedKey: "",
    noteData: null,
  });
  const [passKeyInput, setPassKeyInput] = useState("");
  const [notifications, setNotifications] = useState([]);
  const [showNotifications, setShowNotifications] = useState(false);
  const [notificationBusy, setNotificationBusy] = useState(false);
  const [renameState, setRenameState] = useState({
    open: false,
    noteId: "",
    title: "",
    busy: false,
    error: "",
  });
  const [deleteState, setDeleteState] = useState({
    open: false,
    noteId: "",
    title: "",
    busy: false,
  });
  const [viewerSession, setViewerSession] = useState({
    noteId: "",
    encodedKey: "",
    passKeyText: "",
  });
  const [privacyShield, setPrivacyShield] = useState(false);
  const [noteEvents, setNoteEvents] = useState([]);
  const [screenBlur, setScreenBlur] = useState(false);

  const hashData = useMemo(() => parseShareHash(hash), [hash]);

  useEffect(() => {
    const onHashChange = () => setHash(window.location.hash);
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    const initPersistence = async () => {
      if (!auth) {
        return;
      }

      try {
        await setPersistence(auth, browserLocalPersistence);
      } catch {
        // Continue with Firebase defaults if persistence cannot be set.
      }
    };

    initPersistence();
  }, []);

  useEffect(() => {
    if (!isFirebaseReady || !auth) {
      return undefined;
    }

    const unsubscribe = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      if (nextUser) {
        setScreen("home");
      } else if (!hashData.noteId || !hashData.key) {
        setScreen("landing");
      }
    });

    return unsubscribe;
  }, [hashData.key, hashData.noteId]);

  useEffect(() => {
    if (!user || !db) {
      setNotes([]);
      return undefined;
    }

    const cachedNotes = readLocalNotes(user.uid);
    if (cachedNotes.length) {
      const sortedCached = [...cachedNotes].sort(
        (a, b) => getNoteCreatedAtMs(b) - getNoteCreatedAtMs(a),
      );
      setNotes(sortedCached);
    }

    const notesQuery = query(
      collection(db, "notes"),
      where("ownerUid", "==", user.uid),
    );

    const unsubscribe = onSnapshot(notesQuery, (snapshot) => {
      const parsed = snapshot.docs.map((noteDoc) => ({
        id: noteDoc.id,
        ...noteDoc.data(),
      }));

      parsed.sort((a, b) => getNoteCreatedAtMs(b) - getNoteCreatedAtMs(a));

      if (!parsed.length && cachedNotes.length) {
        return;
      }

      setNotes(parsed);
      writeLocalNotes(user.uid, parsed);
    });

    return unsubscribe;
  }, [user]);

  useEffect(() => {
    if (!user?.uid) {
      return;
    }

    try {
      const raw = window.localStorage.getItem(getViewPrefsKey(user.uid));
      const prefs = JSON.parse(raw || "{}");
      if (prefs.sortMode) {
        setSortMode(prefs.sortMode);
      }
      if (prefs.filterMode) {
        setFilterMode(prefs.filterMode);
      }
    } catch {
      // Ignore malformed local settings.
    }
  }, [user?.uid]);

  useEffect(() => {
    if (!user?.uid) {
      return;
    }

    window.localStorage.setItem(
      getViewPrefsKey(user.uid),
      JSON.stringify({ sortMode, filterMode }),
    );
  }, [user?.uid, sortMode, filterMode]);

  useEffect(() => {
    if (!user || !db) {
      setNotifications([]);
      return undefined;
    }

    const notificationsQuery = query(
      collection(db, "notifications"),
      where("ownerUid", "==", user.uid),
    );

    const unsubscribe = onSnapshot(notificationsQuery, (snapshot) => {
      const rows = snapshot.docs.map((item) => ({
        id: item.id,
        ...item.data(),
      }));

      rows.sort((a, b) => {
        const aMs = a.createdAt?.toMillis?.() ?? 0;
        const bMs = b.createdAt?.toMillis?.() ?? 0;
        return bMs - aMs;
      });

      setNotifications(rows.slice(0, 25));
    });

    return unsubscribe;
  }, [user]);

  useEffect(() => {
    if (!db || !loadState.noteId) {
      setNoteEvents([]);
      return undefined;
    }

    const eventsQuery = query(
      collection(db, "note_events"),
      where("noteId", "==", loadState.noteId),
    );

    const unsubscribe = onSnapshot(eventsQuery, (snapshot) => {
      const rows = snapshot.docs.map((item) => ({
        id: item.id,
        ...item.data(),
      }));

      rows.sort((a, b) => {
        const aMs = a.at?.toMillis?.() ?? 0;
        const bMs = b.at?.toMillis?.() ?? 0;
        return bMs - aMs;
      });

      setNoteEvents(rows.slice(0, 20));
    });

    return unsubscribe;
  }, [db, loadState.noteId]);

  useEffect(() => {
    const shouldEnforceSecureView = screen === "home";

    const onVisibilityChange = () => {
      if (!shouldEnforceSecureView) {
        return;
      }

      if (document.hidden) {
        setPrivacyShield(true);
      }
    };

    const onKeyDown = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      // Block PrintScreen
      if (event.key === "PrintScreen") {
        event.preventDefault();
        setPrivacyShield(true);
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Screenshot attempt detected. Sensitive content hidden.",
        }));
        return;
      }

      // Block Ctrl+P / Cmd+P (Print)
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "p") {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Printing is blocked in secure view mode.",
        }));
        return;
      }

      // Block Shift+PrintScreen (Alternative screenshot)
      if (event.shiftKey && event.key === "PrintScreen") {
        event.preventDefault();
        setPrivacyShield(true);
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Screenshot attempt detected. Content protected.",
        }));
        return;
      }

      // Block Win+Shift+S (Windows screenshot tool)
      if (event.metaKey && event.shiftKey && event.key.toLowerCase() === "s") {
        event.preventDefault();
        setPrivacyShield(true);
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Built-in screenshot tool access blocked.",
        }));
        return;
      }

      // Block Ctrl+C / Cmd+C (Copy) when shield is active
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "c") {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Copying sensitive content is disabled.",
        }));
        return;
      }

      // Block Shift+F2 (Developer console screenshot)
      if (event.shiftKey && event.key === "F2") {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Developer tools screenshot blocked.",
        }));
        return;
      }

      // Block F12 (Developer tools)
      if (event.key === "F12") {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Developer tools access is disabled in secure view.",
        }));
        return;
      }

      // Block Ctrl+Shift+I (Developer tools inspect)
      if (
        (event.ctrlKey || event.metaKey) &&
        event.shiftKey &&
        event.key.toLowerCase() === "i"
      ) {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Developer tools access is disabled in secure view.",
        }));
        return;
      }

      // Block Ctrl+Shift+J (Developer console)
      if (
        (event.ctrlKey || event.metaKey) &&
        event.shiftKey &&
        event.key.toLowerCase() === "j"
      ) {
        event.preventDefault();
        setLoadState((prev) => ({
          ...prev,
          message: "🛡️ Developer tools access is disabled in secure view.",
        }));
        return;
      }
    };

    const onContextMenu = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      event.preventDefault();
      setLoadState((prev) => ({
        ...prev,
        message: "🛡️ Right-click is disabled in secure view mode.",
      }));
    };

    const onDragStart = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      event.preventDefault();
    };

    const onCopy = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      event.preventDefault();
    };

    const onCut = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      event.preventDefault();
    };

    const onSelectStart = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      event.preventDefault();
    };

    const onBeforePrint = (event) => {
      if (!shouldEnforceSecureView) {
        return;
      }

      if (event?.preventDefault) {
        event.preventDefault();
      }
      setPrivacyShield(true);
      setLoadState((prev) => ({
        ...prev,
        message: "Printing is blocked in secure view mode.",
      }));
    };

    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("keydown", onKeyDown);
    document.addEventListener("contextmenu", onContextMenu);
    document.addEventListener("dragstart", onDragStart);
    document.addEventListener("copy", onCopy);
    document.addEventListener("cut", onCut);
    document.addEventListener("selectstart", onSelectStart);
    window.addEventListener("beforeprint", onBeforePrint);

    const onWindowFocus = () => {
      setScreenBlur(false);
    };

    const onWindowBlur = () => {
      setScreenBlur(true);
    };

    window.addEventListener("focus", onWindowFocus);
    window.addEventListener("blur", onWindowBlur);

    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("contextmenu", onContextMenu);
      document.removeEventListener("dragstart", onDragStart);
      document.removeEventListener("copy", onCopy);
      document.removeEventListener("cut", onCut);
      document.removeEventListener("selectstart", onSelectStart);
      window.removeEventListener("beforeprint", onBeforePrint);
      window.removeEventListener("focus", onWindowFocus);
      window.removeEventListener("blur", onWindowBlur);
    };
  }, [screen]);

  const createNotification = async (ownerUid, type, message, metadata = {}) => {
    if (!db || !ownerUid) {
      return;
    }

    try {
      await addDoc(collection(db, "notifications"), {
        ownerUid,
        type,
        message,
        metadata,
        createdAt: serverTimestamp(),
      });
    } catch {
      // best-effort notifications; do not block user flows
    }
  };

  const ensureUserProfile = async (firebaseUser, username = "") => {
    if (!db || !firebaseUser?.uid) {
      return;
    }

    const profileRef = doc(db, "users", firebaseUser.uid);
    await setDoc(
      profileRef,
      {
        uid: firebaseUser.uid,
        email: firebaseUser.email || "",
        displayName:
          username.trim() || firebaseUser.displayName || "Noteify User",
        emailVerified: !!firebaseUser.emailVerified,
        lastLoginAt: serverTimestamp(),
        createdAt: serverTimestamp(),
      },
      { merge: true },
    );
  };

  const handleResendVerification = async () => {
    if (!auth?.currentUser) {
      return;
    }

    setVerificationBusy(true);
    setAuthError("");
    setAuthNotice("");

    try {
      await sendEmailVerification(auth.currentUser);
      setAuthNotice("Verification email sent. Check your inbox.");
    } catch (error) {
      setAuthError(error.message || "Could not send verification email.");
    } finally {
      setVerificationBusy(false);
    }
  };

  useEffect(() => {
    const loadSharedNote = async () => {
      if (!isFirebaseReady || !db || !hashData.noteId || !hashData.key) {
        return;
      }

      setScreen("home");
      setLoadState({
        status: "loading",
        message: "",
        plaintext: "",
        noteId: hashData.noteId,
        ownerUid: "",
        title: "",
        expiresAt: null,
      });

      try {
        const noteRef = doc(db, "notes", hashData.noteId);
        const snapshot = await getDoc(noteRef);

        if (!snapshot.exists()) {
          setLoadState((prev) => ({
            ...prev,
            status: "error",
            message: "This note does not exist or has been deleted.",
          }));
          return;
        }

        const data = snapshot.data();
        const expiresAt = data.expiresAt?.toDate?.() ?? null;

        if (expiresAt && expiresAt.getTime() <= Date.now()) {
          setLoadState((prev) => ({
            ...prev,
            status: "expired",
            message: "This note has expired and is pending permanent deletion.",
            noteId: hashData.noteId,
            ownerUid: data.ownerUid || prev.ownerUid,
            title: data.title || prev.title,
            expiresAt,
          }));
          return;
        }

        // Cache the key locally for future viewing
        saveLocalKey(hashData.noteId, hashData.key);

        // Check if pass key is required
        if (data.requiresPassKey) {
          setPassKeyPrompt({
            visible: true,
            noteId: hashData.noteId,
            encodedKey: hashData.key,
            noteData: {
              id: hashData.noteId,
              ...data,
            },
          });
          return;
        }

        const result = await decryptNoteWithKey(
          { id: hashData.noteId, ...data },
          hashData.key,
        );

        if (!result.success) {
          await logNoteEvent(
            hashData.noteId,
            "view_attempt",
            "failed",
            result.message || "decrypt failed",
          );
          if (result.ipMismatch) {
            setLoadState((prev) => ({
              ...prev,
              status: "error",
              message: result.message,
            }));
          } else {
            setLoadState((prev) => ({
              ...prev,
              status: "error",
              message: result.message || "Could not decrypt this note.",
            }));
          }
          return;
        }

        await logNoteEvent(
          hashData.noteId,
          "view_attempt",
          "success",
          "shared link",
        );
        await createNotification(
          data.ownerUid,
          "note_view",
          `Your note "${data.title || "Untitled note"}" was viewed via shared link.`,
          {
            noteId: hashData.noteId,
            actorUid: user?.uid || null,
            actorEmail: user?.email || null,
          },
        );

        setLoadState({
          status: "ready",
          message: "",
          plaintext: result.plaintext,
          noteId: hashData.noteId,
          ownerUid: data.ownerUid,
          title: data.title || "Untitled note",
          expiresAt,
          attachment: data.attachment || null,
        });
        setViewerSession({
          noteId: hashData.noteId,
          encodedKey: hashData.key,
          passKeyText: "",
        });
        setPrivacyShield(true);

        if (data.oneTimeView && db) {
          await deleteDoc(doc(db, "notes", hashData.noteId));
          removeLocalNote(user?.uid, hashData.noteId);
          setNotes((prev) =>
            prev.filter((item) => item.id !== hashData.noteId),
          );
          setLoadState((prev) => ({
            ...prev,
            message: "One-time note opened and deleted.",
          }));
          await logNoteEvent(
            hashData.noteId,
            "view_attempt",
            "success",
            "one-time deleted",
          );
        }
      } catch (error) {
        await logNoteEvent(
          hashData.noteId,
          "view_attempt",
          "failed",
          "shared load exception",
        );
        setLoadState((prev) => ({
          ...prev,
          status: "error",
          message:
            "Could not decrypt this note. The key may be invalid or the data was tampered with.",
        }));
      }
    };

    loadSharedNote();
  }, [hashData.key, hashData.noteId, user]);

  const filteredNotes = useMemo(() => {
    const now = Date.now();
    const term = searchTerm.trim().toLowerCase();

    const list = notes.filter((item) => {
      const searchMatch = !term || buildNoteSearchText(item).includes(term);
      if (!searchMatch) return false;

      if (filterMode === "protected") {
        return !!item.requiresPassKey;
      }

      if (filterMode === "expiring") {
        const expiresAt = getNoteExpiresAtDate(item);
        if (!expiresAt) return false;
        const diff = expiresAt.getTime() - now;
        return diff > 0 && diff <= 24 * 60 * 60 * 1000;
      }

      if (filterMode === "shared") {
        return !!item.shared;
      }

      if (filterMode === "oneTime") {
        return !!item.oneTimeView;
      }

      if (filterMode === "verified") {
        return !!item.requiresVerifiedEmail;
      }

      if (filterMode === "attachment") {
        return !!item.attachment;
      }

      return true;
    });

    list.sort((a, b) => {
      if (sortMode === "title") {
        return (a.title || "").localeCompare(b.title || "");
      }

      if (sortMode === "expiry") {
        const aExp =
          getNoteExpiresAtDate(a)?.getTime?.() ?? Number.MAX_SAFE_INTEGER;
        const bExp =
          getNoteExpiresAtDate(b)?.getTime?.() ?? Number.MAX_SAFE_INTEGER;
        return aExp - bExp;
      }

      return getNoteCreatedAtMs(b) - getNoteCreatedAtMs(a);
    });

    return list;
  }, [notes, searchTerm, filterMode, sortMode]);

  const stats = useMemo(() => {
    const now = Date.now();
    const expiringSoon = notes.filter((item) => {
      const exp = getNoteExpiresAtDate(item)?.getTime?.();
      return !!exp && exp > now && exp - now <= 24 * 60 * 60 * 1000;
    }).length;

    return {
      total: notes.length,
      protected: notes.filter((item) => !!item.requiresPassKey).length,
      expiringSoon,
    };
  }, [notes]);

  const unreadNotificationsCount = useMemo(
    () => notifications.filter((item) => !item.readAt).length,
    [notifications],
  );

  const groupedNotifications = useMemo(() => {
    const groups = [];
    const map = new Map();

    notifications.slice(0, 12).forEach((item) => {
      const date = item.createdAt?.toDate?.() ?? null;
      const label = getRelativeDateLabel(date);

      if (!map.has(label)) {
        const bucket = { label, items: [] };
        map.set(label, bucket);
        groups.push(bucket);
      }

      map.get(label).items.push(item);
    });

    return groups;
  }, [notifications]);

  const totalPages = Math.max(
    1,
    Math.ceil(filteredNotes.length / NOTES_PER_PAGE),
  );

  const paginatedNotes = useMemo(() => {
    const start = (currentPage - 1) * NOTES_PER_PAGE;
    return filteredNotes.slice(start, start + NOTES_PER_PAGE);
  }, [filteredNotes, currentPage]);

  useEffect(() => {
    if (currentPage > totalPages && totalPages > 0) {
      setCurrentPage(1);
    }
  }, [currentPage, totalPages]);

  useEffect(() => {
    setCurrentPage(1);
  }, [searchTerm, filterMode, sortMode]);

  // Safety check: if paginatedNotes is empty but filteredNotes has items, reset page
  useEffect(() => {
    if (
      paginatedNotes.length === 0 &&
      filteredNotes.length > 0 &&
      currentPage > 1
    ) {
      setCurrentPage(1);
    }
  }, [paginatedNotes.length, filteredNotes.length, currentPage]);

  const passKeyStrength = useMemo(() => getPasskeyStrength(passKey), [passKey]);

  const resetAuthForm = () => {
    setForm({
      username: "",
      email: "",
      password: "",
      confirmPassword: "",
    });
    setAuthError("");
    setAuthNotice("");
  };

  const handleAuthSubmit = async (event) => {
    event.preventDefault();
    setAuthError("");
    setAuthNotice("");

    if (!isFirebaseReady || !auth) {
      setAuthError("Firebase is not configured.");
      return;
    }

    const normalizedEmail = form.email.trim().toLowerCase();
    const normalizedPassword = form.password;

    if (!normalizedEmail || !normalizedPassword) {
      setAuthError("Email and password are required.");
      return;
    }

    if (authMode === "signup") {
      if (!form.username.trim()) {
        setAuthError("Username is required.");
        return;
      }

      if (form.password.length < 6) {
        setAuthError("Password must be at least 6 characters.");
        return;
      }

      if (form.password !== form.confirmPassword) {
        setAuthError("Passwords do not match.");
        return;
      }
    }

    setAuthBusy(true);

    try {
      if (authMode === "signup") {
        const creds = await createUserWithEmailAndPassword(
          auth,
          normalizedEmail,
          normalizedPassword,
        );

        await updateProfile(creds.user, {
          displayName: form.username.trim(),
        });

        await sendEmailVerification(creds.user);
        setAuthNotice("Account created. Verification email sent.");

        await ensureUserProfile(creds.user, form.username);

        await createNotification(
          creds.user.uid,
          "login",
          `New login to your account: ${creds.user.email || "unknown email"}`,
          { mode: "signup" },
        );
      } else {
        const creds = await signInWithEmailAndPassword(
          auth,
          normalizedEmail,
          normalizedPassword,
        );

        await reload(creds.user);

        if (!creds.user.emailVerified) {
          await sendEmailVerification(creds.user);
          setAuthNotice(
            "Your email is not verified. We sent a verification email.",
          );
        }

        await ensureUserProfile(creds.user);

        await createNotification(
          creds.user.uid,
          "login",
          `New login to your account: ${creds.user.email || "unknown email"}`,
          { mode: "login" },
        );
      }

      resetAuthForm();
      setScreen("home");
    } catch (error) {
      setAuthError(getAuthErrorMessage(error));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    if (!auth) {
      return;
    }

    setIsSigningOut(true);

    try {
      await signOut(auth);
      setScreen("landing");
    } finally {
      setIsSigningOut(false);
    }
  };

  const handleMarkAllNotificationsRead = async () => {
    if (!db || !user?.uid) {
      return;
    }

    const unreadItems = notifications.filter((item) => !item.readAt);
    if (!unreadItems.length) {
      return;
    }

    setNotificationBusy(true);
    try {
      await Promise.all(
        unreadItems.map((item) =>
          updateDoc(doc(db, "notifications", item.id), {
            readAt: serverTimestamp(),
          }),
        ),
      );
    } finally {
      setNotificationBusy(false);
    }
  };

  const handleClearOldNotifications = async () => {
    if (!db || !user?.uid) {
      return;
    }

    const cutoffMs = Date.now() - 7 * 24 * 60 * 60 * 1000;
    const oldItems = notifications.filter((item) => {
      const createdMs = item.createdAt?.toMillis?.() ?? 0;
      return createdMs > 0 && createdMs < cutoffMs;
    });

    if (!oldItems.length) {
      return;
    }

    setNotificationBusy(true);
    try {
      await Promise.all(
        oldItems.map((item) => deleteDoc(doc(db, "notifications", item.id))),
      );
    } finally {
      setNotificationBusy(false);
    }
  };

  const handleCreateNote = async (event) => {
    event.preventDefault();

    if (!isFirebaseReady || !db || !user || !noteText.trim()) {
      return;
    }

    setIsCreating(true);
    setCopied(false);

    try {
      const { cryptoKey, encodedKey } = await generateNoteKey();
      const expiresAt = new Date(Date.now() + ttlMinutes * 60 * 1000);

      let finalKey = cryptoKey;
      let storedIP = null;

      // Apply pass key if provided
      if (passKey.trim()) {
        const passKeyDerived = await deriveKeyFromPassKey(passKey.trim());
        finalKey = await mixKeys(cryptoKey, passKeyDerived);
      }

      // Get IP if using IP-based security
      if (securityMethod === "IP Address Code (Device Lock)") {
        storedIP = await getUserIP();
      }

      const encrypted = await encryptText(noteText.trim(), finalKey);
      let encryptedAttachment = null;

      if (noteAttachment) {
        if (noteAttachment.size > 200 * 1024) {
          setLoadState((prev) => ({
            ...prev,
            status: "error",
            message:
              "Attachment too large. Keep attachments under 200KB for secure inline storage.",
          }));
          setIsCreating(false);
          return;
        }

        const encryptedFile = await encryptFile(noteAttachment, finalKey);
        encryptedAttachment = {
          iv: encryptedFile.iv,
          ciphertext: encodeBytes(encryptedFile.ciphertext),
          mimeType: encryptedFile.mimeType,
          originalName: encryptedFile.originalName,
          size: noteAttachment.size,
        };
      }

      const docRef = await addDoc(collection(db, "notes"), {
        ownerUid: user.uid,
        title: noteTitle.trim() || "Untitled note",
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        algo: "AES-GCM-256",
        securityMethod,
        requiresPassKey: !!passKey.trim(),
        storedIP: storedIP,
        oneTimeView,
        requiresVerifiedEmail,
        shared: false,
        attachment: encryptedAttachment,
        createdAt: serverTimestamp(),
        expiresAt: Timestamp.fromDate(expiresAt),
      });

      const localNote = {
        id: docRef.id,
        ownerUid: user.uid,
        title: noteTitle.trim() || "Untitled note",
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        algo: "AES-GCM-256",
        securityMethod,
        requiresPassKey: !!passKey.trim(),
        storedIP,
        oneTimeView,
        requiresVerifiedEmail,
        shared: false,
        attachment: encryptedAttachment,
        createdAtMs: Date.now(),
        expiresAtMs: expiresAt.getTime(),
      };

      upsertLocalNote(user.uid, localNote);
      setNotes((prev) =>
        [localNote, ...prev.filter((item) => item.id !== localNote.id)].sort(
          (a, b) => getNoteCreatedAtMs(b) - getNoteCreatedAtMs(a),
        ),
      );

      // Keep creator key locally so notes can be viewed from the sidebar.
      saveLocalKey(docRef.id, encodedKey);

      const shareLink = `${window.location.origin}${window.location.pathname}#note=${docRef.id}&key=${encodedKey}`;
      setLastCreatedNoteId(docRef.id);
      setCreatedLink(shareLink);
      setNoteTitle("");
      setNoteText("");
      setPassKey("");
      setNoteAttachment(null);
      setOneTimeView(false);
      setRequiresVerifiedEmail(false);
      setShowCreatePassKey(false);
      setIsCreatingNewNote(false);
    } finally {
      setIsCreating(false);
    }
  };

  const handleCopyLink = async () => {
    if (!createdLink) {
      return;
    }

    setIsCopyingLink(true);

    try {
      await navigator.clipboard.writeText(createdLink);

      if (lastCreatedNoteId) {
        setNotes((prev) =>
          prev.map((item) =>
            item.id === lastCreatedNoteId ? { ...item, shared: true } : item,
          ),
        );
        const cached = readLocalNotes(user?.uid);
        const nextCached = cached.map((item) =>
          item.id === lastCreatedNoteId ? { ...item, shared: true } : item,
        );
        writeLocalNotes(user?.uid, nextCached);
        if (db && user) {
          try {
            await updateDoc(doc(db, "notes", lastCreatedNoteId), {
              shared: true,
            });
          } catch {
            // local cache still marks it shared when offline or rules block updates
          }
        }
      }

      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } finally {
      setIsCopyingLink(false);
    }
  };

  const handleRefreshNotes = async () => {
    if (!db || !user?.uid) {
      return;
    }

    try {
      const notesQuery = query(
        collection(db, "notes"),
        where("ownerUid", "==", user.uid),
      );
      const snapshot = await getDocs(notesQuery);
      const parsed = snapshot.docs.map((noteDoc) => ({
        id: noteDoc.id,
        ...noteDoc.data(),
      }));

      parsed.sort((a, b) => getNoteCreatedAtMs(b) - getNoteCreatedAtMs(a));
      setNotes(parsed);
      writeLocalNotes(user.uid, parsed);
    } catch (err) {
      console.error("Failed to refresh notes:", err);
    }
  };

  const openRenameNote = (note) => {
    setRenameState({
      open: true,
      noteId: note.id,
      title: note.title || "",
      busy: false,
      error: "",
    });
  };

  const handleRenameNote = async (event) => {
    event.preventDefault();
    const nextTitle = renameState.title.trim();

    if (!nextTitle) {
      setRenameState((prev) => ({ ...prev, error: "Title cannot be empty." }));
      return;
    }

    if (!db || !renameState.noteId) {
      return;
    }

    setRenameState((prev) => ({ ...prev, busy: true, error: "" }));

    try {
      await updateDoc(doc(db, "notes", renameState.noteId), {
        title: nextTitle,
      });

      setNotes((prev) =>
        prev.map((item) =>
          item.id === renameState.noteId ? { ...item, title: nextTitle } : item,
        ),
      );

      if (user?.uid) {
        const cached = readLocalNotes(user.uid);
        writeLocalNotes(
          user.uid,
          cached.map((item) =>
            item.id === renameState.noteId
              ? { ...item, title: nextTitle }
              : item,
          ),
        );
      }

      setRenameState({
        open: false,
        noteId: "",
        title: "",
        busy: false,
        error: "",
      });
    } catch {
      setRenameState((prev) => ({
        ...prev,
        busy: false,
        error: "Could not rename note. Try again.",
      }));
    }
  };

  const requestDeleteNote = (noteId, title) => {
    setDeleteState({
      open: true,
      noteId,
      title: title || "Untitled note",
      busy: false,
    });
  };

  const handleConfirmDeleteNote = async () => {
    if (!db || !deleteState.noteId || !user?.uid) {
      return;
    }

    setDeleteState((prev) => ({ ...prev, busy: true }));

    try {
      await deleteDoc(doc(db, "notes", deleteState.noteId));
      removeLocalNote(user.uid, deleteState.noteId);
      setNotes((prev) => prev.filter((item) => item.id !== deleteState.noteId));

      if (loadState.noteId === deleteState.noteId) {
        setLoadState((prev) => ({
          ...prev,
          status: "error",
          message: "The note was deleted.",
          plaintext: "",
        }));
      }

      setDeleteState({ open: false, noteId: "", title: "", busy: false });
    } catch {
      setDeleteState((prev) => ({ ...prev, busy: false }));
    }
  };

  const logNoteEvent = async (noteId, eventType, outcome, detail = "") => {
    if (!db || !noteId) {
      return;
    }

    try {
      await addDoc(collection(db, "note_events"), {
        noteId,
        eventType,
        outcome,
        detail,
        actorUid: user?.uid || null,
        actorEmail: user?.email || null,
        at: serverTimestamp(),
      });
    } catch {
      // Ignore logging failures; do not block note access.
    }
  };

  const decryptNoteWithKey = async (note, encodedKey, passKeyText = "") => {
    try {
      let cryptoKey = await importNoteKey(encodedKey);

      // Check pass key requirement
      if (note.requiresPassKey && !passKeyText) {
        return {
          success: false,
          code: "PASSKEY_REQUIRED",
          message: "Passkey required to open this note.",
        };
      }

      if (note.requiresVerifiedEmail) {
        if (!user) {
          return {
            success: false,
            code: "EMAIL_VERIFIED_REQUIRED",
            message: "Please sign in with a verified email to view this note.",
          };
        }
        if (!user.emailVerified) {
          return {
            success: false,
            code: "EMAIL_VERIFIED_REQUIRED",
            message:
              "Your email is not verified. Verify your email, then try again.",
          };
        }
      }

      // Check IP requirement
      if (note.securityMethod === "IP Address Code (Device Lock)") {
        const currentIP = await getUserIP();
        if (note.storedIP && currentIP !== note.storedIP) {
          return {
            success: false,
            code: "IP_MISMATCH",
            ipMismatch: true,
            message: "This note is locked to a different device/IP address.",
          };
        }
      }

      let finalKey = cryptoKey;

      // Apply pass key if required and provided
      if (note.requiresPassKey && passKeyText) {
        const passKeyDerived = await deriveKeyFromPassKey(passKeyText);
        finalKey = await mixKeys(cryptoKey, passKeyDerived);
      }

      const plaintext = await decryptText(note.ciphertext, note.iv, finalKey);
      return { success: true, plaintext };
    } catch {
      if (note.requiresPassKey && passKeyText) {
        return {
          success: false,
          code: "WRONG_PASSKEY",
          message: "Wrong passkey. Please try again.",
        };
      }

      return {
        success: false,
        code: "DECRYPT_FAILED",
        error: true,
        message: "Failed to decrypt note.",
      };
    }
  };

  const handlePassKeySubmit = async () => {
    if (!passKeyPrompt.noteId || !passKeyInput.trim()) {
      return;
    }

    const note =
      passKeyPrompt.noteData ||
      notes.find((n) => n.id === passKeyPrompt.noteId) ||
      null;
    if (!note) return;

    const expiresAt = getNoteExpiresAtDate(note);
    setLoadState({
      status: "loading",
      message: "",
      plaintext: "",
      noteId: note.id,
      ownerUid: note.ownerUid,
      title: note.title || "Untitled note",
      expiresAt,
    });

    setIsUnlockingNote(true);

    try {
      const keyring = getLocalKeyring();
      const encodedKey = passKeyPrompt.encodedKey || keyring[note.id];

      if (!encodedKey) {
        setLoadState((prev) => ({
          ...prev,
          status: "error",
          message: "No decryption key found. Please open the share link first.",
        }));
        setPassKeyPrompt({ ...passKeyPrompt, visible: false });
        await logNoteEvent(
          note.id,
          "view_attempt",
          "failed",
          "no key available",
        );
        return;
      }

      const result = await decryptNoteWithKey(
        note,
        encodedKey,
        passKeyInput.trim(),
      );

      if (!result.success) {
        setLoadState((prev) => ({
          ...prev,
          status: "error",
          message: result.message || "Incorrect pass key or decryption failed.",
        }));
        await logNoteEvent(
          note.id,
          "view_attempt",
          "failed",
          result.code || "passkey submit failed",
        );
        setPassKeyInput("");
        return;
      }

      await logNoteEvent(note.id, "view_attempt", "success", "passkey unlock");
      await createNotification(
        note.ownerUid,
        "note_view",
        `Your note "${note.title || "Untitled note"}" was viewed.`,
        {
          noteId: note.id,
          actorUid: user?.uid || null,
          actorEmail: user?.email || null,
        },
      );

      setLoadState({
        status: "ready",
        message: "",
        plaintext: result.plaintext,
        noteId: note.id,
        ownerUid: note.ownerUid,
        title: note.title || "Untitled note",
        expiresAt,
        attachment: note.attachment || null,
      });
      setViewerSession({
        noteId: note.id,
        encodedKey,
        passKeyText: passKeyInput.trim(),
      });
      setPrivacyShield(true);

      if (note.oneTimeView && db) {
        await deleteDoc(doc(db, "notes", note.id));
        if (user?.uid) {
          removeLocalNote(user.uid, note.id);
        }
        setNotes((prev) => prev.filter((item) => item.id !== note.id));
        setLoadState((prev) => ({
          ...prev,
          message: "One-time note opened and deleted.",
        }));
        await logNoteEvent(
          note.id,
          "view_attempt",
          "success",
          "one-time deleted",
        );
      }

      setPassKeyPrompt({
        visible: false,
        noteId: "",
        encodedKey: "",
        noteData: null,
      });
      setPassKeyInput("");
    } catch {
      setLoadState((prev) => ({
        ...prev,
        status: "error",
        message: "Could not decrypt this note.",
      }));
      await logNoteEvent(
        note.id,
        "view_attempt",
        "failed",
        "passkey submit exception",
      );
      setPassKeyInput("");
    } finally {
      setIsUnlockingNote(false);
    }
  };

  const handleDeleteLoadedNote = async () => {
    if (!db || !user || loadState.ownerUid !== user.uid || !loadState.noteId) {
      return;
    }

    requestDeleteNote(loadState.noteId, loadState.title || "Untitled note");
  };

  const handleDownloadLoadedNote = async () => {
    if (!loadState.noteId || !loadState.plaintext) {
      return;
    }

    setIsDownloadingText(true);

    const filename = `${(loadState.title || "note")
      .replace(/[^a-z0-9-_]+/gi, "_")
      .slice(0, 50)}.txt`;

    const blob = new Blob([loadState.plaintext], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);

    try {
      await logNoteEvent(
        loadState.noteId,
        "download_attempt",
        "success",
        "plaintext download",
      );
      await createNotification(
        loadState.ownerUid,
        "note_download",
        `Your note "${loadState.title || "Untitled note"}" was downloaded.`,
        {
          noteId: loadState.noteId,
          actorUid: user?.uid || null,
          actorEmail: user?.email || null,
        },
      );
    } finally {
      setIsDownloadingText(false);
    }
  };

  const handleDownloadAttachment = async () => {
    if (!loadState.attachment || !viewerSession.encodedKey) {
      return;
    }

    const note = notes.find((item) => item.id === viewerSession.noteId) || {
      requiresPassKey: false,
    };

    setIsDownloadingAttachment(true);

    try {
      let cryptoKey = await importNoteKey(viewerSession.encodedKey);

      if (note.requiresPassKey && viewerSession.passKeyText) {
        const passKeyDerived = await deriveKeyFromPassKey(
          viewerSession.passKeyText,
        );
        cryptoKey = await mixKeys(cryptoKey, passKeyDerived);
      }

      const bytes = await decryptFileAttachment(
        loadState.attachment.ciphertext,
        loadState.attachment.iv,
        cryptoKey,
      );

      const blob = new Blob([bytes], {
        type: loadState.attachment.mimeType || "application/octet-stream",
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = loadState.attachment.originalName || "attachment.bin";
      anchor.click();
      URL.revokeObjectURL(url);

      await logNoteEvent(
        loadState.noteId,
        "download_attempt",
        "success",
        "attachment download",
      );
      await createNotification(
        loadState.ownerUid,
        "note_download",
        `Attachment from note "${loadState.title || "Untitled note"}" was downloaded.`,
        {
          noteId: loadState.noteId,
          actorUid: user?.uid || null,
          actorEmail: user?.email || null,
        },
      );
    } catch {
      setLoadState((prev) => ({
        ...prev,
        status: "error",
        message: "Could not decrypt the attachment.",
      }));
    } finally {
      setIsDownloadingAttachment(false);
    }
  };

  const handleViewNote = async (note) => {
    setActiveViewNoteId(note.id);

    const expiresAt = getNoteExpiresAtDate(note);

    if (expiresAt && expiresAt.getTime() <= Date.now()) {
      setLoadState({
        status: "expired",
        message: "This note has expired.",
        plaintext: "",
        noteId: note.id,
        ownerUid: note.ownerUid,
        title: note.title || "Untitled note",
        expiresAt,
      });
      return;
    }

    // Check if pass key is required
    if (note.requiresPassKey) {
      setPassKeyPrompt({
        visible: true,
        noteId: note.id,
        encodedKey: "",
        noteData: note,
      });
      setPassKeyInput("");
      return;
    }

    setLoadState({
      status: "loading",
      message: "",
      plaintext: "",
      noteId: note.id,
      ownerUid: note.ownerUid,
      title: note.title || "Untitled note",
      expiresAt,
    });

    try {
      const keyring = getLocalKeyring();
      const encodedKey = keyring[note.id];

      if (!encodedKey) {
        setLoadState((prev) => ({
          ...prev,
          status: "error",
          message:
            "No local decryption key found for this note on this device. Open the original share link once to cache it.",
        }));
        await logNoteEvent(note.id, "view_attempt", "failed", "no local key");
        return;
      }

      const result = await decryptNoteWithKey(note, encodedKey);

      if (!result.success) {
        await logNoteEvent(
          note.id,
          "view_attempt",
          "failed",
          result.code || result.message || "view failed",
        );
        if (result.ipMismatch) {
          setLoadState((prev) => ({
            ...prev,
            status: "error",
            message: result.message,
          }));
        } else {
          setLoadState((prev) => ({
            ...prev,
            status: "error",
            message: result.message || "Could not decrypt this note.",
          }));
        }
        return;
      }

      await logNoteEvent(note.id, "view_attempt", "success", "sidebar view");
      await createNotification(
        note.ownerUid,
        "note_view",
        `Your note "${note.title || "Untitled note"}" was viewed.`,
        {
          noteId: note.id,
          actorUid: user?.uid || null,
          actorEmail: user?.email || null,
        },
      );

      setLoadState({
        status: "ready",
        message: "",
        plaintext: result.plaintext,
        noteId: note.id,
        ownerUid: note.ownerUid,
        title: note.title || "Untitled note",
        expiresAt,
        attachment: note.attachment || null,
      });
      setViewerSession({
        noteId: note.id,
        encodedKey,
        passKeyText: "",
      });
      setPrivacyShield(true);

      if (note.oneTimeView && db) {
        await deleteDoc(doc(db, "notes", note.id));
        if (user?.uid) {
          removeLocalNote(user.uid, note.id);
        }
        setNotes((prev) => prev.filter((item) => item.id !== note.id));
        setLoadState((prev) => ({
          ...prev,
          message: "One-time note opened and deleted.",
        }));
        await logNoteEvent(
          note.id,
          "view_attempt",
          "success",
          "one-time deleted",
        );
      }
    } catch {
      setLoadState((prev) => ({
        ...prev,
        status: "error",
        message: "Could not decrypt this note from local cache.",
      }));
      await logNoteEvent(
        note.id,
        "view_attempt",
        "failed",
        "sidebar exception",
      );
    } finally {
      setActiveViewNoteId("");
    }
  };

  if (screen === "landing") {
    return (
      <main className={`landingStudio ${screenBlur ? "screenBlur" : ""}`}>
        <GridBackground className="opacity-35" />

        <section className="landingNavCard">
          <div className="landingBrand">
            <img src={logo} alt="Noteify" className="landingLogo" />
          </div>
          <div className="landingNavTitle" aria-hidden="true">
            Noteify<span>.</span>
          </div>
          <div className="landingNavAuth">
            <button
              type="button"
              className="landingSignUp"
              onClick={() => setScreen("auth")}
            >
              Sign Up
            </button>
            <button
              type="button"
              className="landingLogIn"
              onClick={() => setScreen("auth")}
            >
              Log In
            </button>
          </div>
        </section>

        <section className="landingHeroCard">
          <div className="landingHeroText">
            <p className="landingEyebrow">Secure notes for focused teams</p>
            <h1>
              Secure <span>note-sharing</span>,
              <br />
              built for teams
            </h1>
            <p>
              Create encrypted notes, share with confidence,
              <br />
              and control access with passkeys and expiry timers.
            </p>
            <ShimmerButton
              type="button"
              className="landingHeroButton"
              onClick={() => setScreen("auth")}
            >
              Try For Free
            </ShimmerButton>
          </div>

          <div className="landingIllustrationCard" aria-hidden="true">
            <img
              className="landingHeroImage"
              src="/landing/hero-illustration.png"
              alt=""
            />
          </div>
        </section>

        <section className="landingFeatureIntro">
          <h2>Everything you need for private notes and controlled access</h2>
          <p>
            Noteify combines encryption, link sharing, and access controls in
            one workspace.
          </p>
        </section>

        <section className="landingFeatureCanvas">
          <article className="landingFeatureCard featureA">
            <h3>Encrypted Notes</h3>
            <p>Write and protect every note before it is shared.</p>
            <ul>
              <li>🔐 End-to-end encryption</li>
              <li>🗝️ Passkey protected access</li>
              <li>⏱️ Expiry timer per note</li>
              <li>🧨 Optional one-time view</li>
            </ul>
          </article>

          <article className="landingTextBlock featureB">
            <h3>Secure Editor</h3>
            <p>Create private notes fast with built-in protection</p>
          </article>

          <article className="landingFeatureCard featureD">
            <h4>⏳ Auto-Delete Timer</h4>
            <small>Remove sensitive notes automatically</small>
          </article>

          <article className="landingTextBlock featureC">
            <h3>Controlled Sharing</h3>
            <p>Share links safely with rules you control</p>
          </article>

          <article className="landingFeatureCard featureTodoA">
            <ul>
              <li>✓ Set note expiry</li>
              <li>✓ Require passkey</li>
              <li>✓ Enable one-time view</li>
              <li>✓ Attach a secure file</li>
              <li>✓ Track access logs</li>
              <li>✓ Delete instantly</li>
            </ul>
          </article>

          <article className="landingFeatureCard featureTodoB">
            <ul>
              <li>✓ Verified email checks</li>
              <li>✓ Owner-only actions</li>
              <li>✓ Safe team handoffs</li>
              <li>✓ Event notifications</li>
              <li>✓ Session protection</li>
              <li>✓ Local key support</li>
            </ul>
          </article>

          <article className="landingFeatureCard featureE">
            <h3>📋 Activity Logs</h3>
            <p>See exactly when notes are viewed</p>
          </article>

          <article className="landingFeatureCard featureF">
            <p>Keep every access event visible for better accountability.</p>
            <ul>
              <li>View attempts</li>
              <li>Successful unlocks</li>
              <li>One-time deletions</li>
            </ul>
          </article>

          <article className="landingTextBlock featureG">
            <h3>One-Time Notes</h3>
            <p>Share secrets once, then auto-destroy after opening</p>
          </article>

          <article className="landingTextBlock featureH">
            <h3>Protected Attachments</h3>
            <p>Send files securely with the same note controls</p>
          </article>

          <article className="landingFeatureCard featureI">
            <h3>Team Handoffs</h3>
            <p>Share sensitive context with clear ownership and controls.</p>
            <div className="innerBox">
              👥 Owner permissions
              <br />
              🔐 Passkey unlock
              <br />
              🧾 Event history
            </div>
          </article>

          <article className="landingFeatureCard featureJ">
            <h3>Verification Controls</h3>
            <p>Allow viewing only after verification when required.</p>
            <div className="innerBox">
              ✅ Verified email gate
              <br />
              ⛔ Block unverified access
              <br />
              🔔 Notify owners
            </div>
          </article>
        </section>

        <section className="landingBottomCta">
          <ShimmerButton
            type="button"
            className="landingHeroButton"
            onClick={() => setScreen("auth")}
          >
            Get Started
          </ShimmerButton>
        </section>
      </main>
    );
  }

  if (screen === "auth") {
    return (
      <main
        className={`authShell relative overflow-hidden ${screenBlur ? "screenBlur" : ""}`}
      >
        <GridBackground className="opacity-80" />
        <GlowPanel className="authCard relative z-10">
          <h1 className="bg-gradient-to-r from-orange-900 to-orange-700 bg-clip-text text-transparent">
            {authMode === "signup" ? "Sign Up" : "Login"}
          </h1>

          <form className="authForm" onSubmit={handleAuthSubmit}>
            {authMode === "signup" ? (
              <input
                type="text"
                placeholder="User Name"
                value={form.username}
                onChange={(event) =>
                  setForm((prev) => ({ ...prev, username: event.target.value }))
                }
              />
            ) : null}

            <input
              type="email"
              placeholder="Email ID"
              value={form.email}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, email: event.target.value }))
              }
            />
            <small className="fieldHint">
              Use your active email for verification.
            </small>

            <input
              type="password"
              placeholder="Set Password"
              value={form.password}
              onChange={(event) =>
                setForm((prev) => ({ ...prev, password: event.target.value }))
              }
            />
            <small className="fieldHint">
              Use at least 6 characters. A strong password is recommended.
            </small>

            {authMode === "signup" ? (
              <input
                type="password"
                placeholder="Re-enter Same Password"
                value={form.confirmPassword}
                onChange={(event) =>
                  setForm((prev) => ({
                    ...prev,
                    confirmPassword: event.target.value,
                  }))
                }
              />
            ) : null}

            {authError ? <p className="errorText">{authError}</p> : null}
            {authNotice ? <p className="noticeText">{authNotice}</p> : null}

            <div className="authHelpRow">
              <button
                type="button"
                className="ghost"
                onClick={handleResendVerification}
                disabled={verificationBusy || !form.email.trim()}
              >
                {verificationBusy ? "Sending..." : "Resend Verification Email"}
              </button>
            </div>

            <div className="authActions">
              <button
                type="button"
                className="ghost btnSecondary"
                onClick={() => {
                  resetAuthForm();
                  setScreen("landing");
                }}
              >
                Back
              </button>

              <ShimmerButton
                type="submit"
                className="min-w-36 btnPrimary"
                disabled={authBusy}
              >
                {authBusy
                  ? "Please wait..."
                  : authMode === "signup"
                    ? "Create Account"
                    : "Login"}
              </ShimmerButton>
            </div>
          </form>

          <button
            type="button"
            className="switchMode"
            onClick={() => {
              resetAuthForm();
              setAuthMode((prev) => (prev === "signup" ? "login" : "signup"));
            }}
          >
            {authMode === "signup"
              ? "Already have an account? Login"
              : "Need an account? Sign up"}
          </button>
        </GlowPanel>
      </main>
    );
  }

  return (
    <main
      className={`homeShell relative overflow-hidden ${screenBlur ? "screenBlur" : ""}`}
    >
      <GridBackground className="opacity-80" />

      <header className="homeTopBar">
        <div className="homeTopBarText">
          <p className="homeTitle">Noteify Workspace</p>
          <small>Signed in as {user?.email || "guest"}</small>
        </div>

        <div className="topBarActions">
          <button
            type="button"
            className="ghost btnSecondary"
            onClick={() => setShowNotifications((prev) => !prev)}
          >
            {showNotifications
              ? "Hide Notifications"
              : `Notifications (${unreadNotificationsCount})`}
            {unreadNotificationsCount > 0 ? (
              <span className="notifDot" aria-hidden="true" />
            ) : null}
          </button>

          <button
            type="button"
            className="dangerBtn"
            onClick={handleSignOut}
            disabled={isSigningOut}
          >
            {isSigningOut ? "Signing out..." : "Sign Out"}
          </button>
        </div>
      </header>

      <section className="statsGrid">
        <article className="statCard">
          <p>Total notes</p>
          <strong>{stats.total}</strong>
        </article>
        <article className="statCard">
          <p>Protected</p>
          <strong>{stats.protected}</strong>
        </article>
        <article className="statCard">
          <p>Expiring soon</p>
          <strong>{stats.expiringSoon}</strong>
        </article>
      </section>

      {showNotifications ? (
        <section className="notificationsPanel">
          <div className="notificationsHeader">
            <h3>Recent Activity</h3>
            <div className="notificationsActions">
              <button
                type="button"
                className="noteAction"
                onClick={handleMarkAllNotificationsRead}
                disabled={notificationBusy || !unreadNotificationsCount}
              >
                Mark all read
              </button>
              <button
                type="button"
                className="noteAction"
                onClick={handleClearOldNotifications}
                disabled={notificationBusy}
              >
                Clear old
              </button>
            </div>
          </div>
          {notifications.length ? (
            groupedNotifications.map((group) => (
              <div key={group.label} className="notifGroup">
                <h4>{group.label}</h4>
                <ul>
                  {group.items.map((item) => (
                    <li
                      key={item.id}
                      className={!item.readAt ? "notifUnread" : ""}
                    >
                      <p>{item.message}</p>
                      <small>
                        {item.createdAt?.toDate?.()?.toLocaleString?.() ||
                          "just now"}
                      </small>
                    </li>
                  ))}
                </ul>
              </div>
            ))
          ) : (
            <p className="emptyNote">No notifications yet.</p>
          )}
        </section>
      ) : null}

      <section className="homeGrid">
        <aside className="sidebar">
          <div className="sidebarLogo">
            <img src={logo} alt="Noteify Logo" />
          </div>
          <div className="searchRow">
            <input
              type="search"
              placeholder="Search notes"
              name="note-search"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
            />
            {searchTerm.trim() ? (
              <button
                type="button"
                className="noteAction"
                onClick={() => setSearchTerm("")}
              >
                Clear
              </button>
            ) : (
              <button
                type="button"
                className="noteAction"
                onClick={handleRefreshNotes}
                title="Refresh notes"
              >
                ↻
              </button>
            )}
            <button
              type="button"
              className="plusBtn btnSecondary"
              onClick={() => {
                setNoteTitle("");
                setNoteText("");
                setNoteAttachment(null);
                setPassKey("");
                setOneTimeView(false);
                setRequiresVerifiedEmail(false);
                setShowCreatePassKey(false);
                setCreatedLink("");
                setCopied(false);
                setIsCreatingNewNote(true);
              }}
            >
              +
            </button>
          </div>

          <div className="listControls">
            <select
              value={sortMode}
              onChange={(event) => setSortMode(event.target.value)}
            >
              <option value="newest">Newest</option>
              <option value="expiry">Expiry</option>
              <option value="title">Title</option>
            </select>
            <select
              value={filterMode}
              onChange={(event) => setFilterMode(event.target.value)}
            >
              <option value="all">All</option>
              <option value="protected">Protected</option>
              <option value="expiring">Expiring 24h</option>
              <option value="shared">Shared</option>
              <option value="oneTime">One-time</option>
              <option value="verified">Verified-only</option>
              <option value="attachment">Attachments</option>
            </select>
          </div>

          <ul className="notesList">
            {paginatedNotes.length ? (
              paginatedNotes.map((item) => (
                <li key={item.id}>
                  <p className="noteName">{item.title || "Untitled note"}</p>
                  <div className="noteBadges">
                    {item.requiresPassKey ? (
                      <span className="badge">Protected</span>
                    ) : null}
                    {item.oneTimeView ? (
                      <span className="badge">One-time</span>
                    ) : null}
                    {item.shared ? <span className="badge">Shared</span> : null}
                    {item.attachment ? (
                      <span className="badge">Attachment</span>
                    ) : null}
                  </div>
                  <div className="noteMetaRow">
                    <span>
                      Expires{" "}
                      {getNoteExpiresAtDate(item)?.toLocaleString?.() || "soon"}
                    </span>
                    <button
                      type="button"
                      className="noteAction"
                      disabled={activeViewNoteId === item.id}
                      onClick={() => handleViewNote(item)}
                    >
                      {activeViewNoteId === item.id ? "Decrypting..." : "View"}
                    </button>
                  </div>
                  <div className="noteRowActions">
                    <button
                      type="button"
                      className="noteAction"
                      onClick={() => openRenameNote(item)}
                    >
                      Rename
                    </button>
                    <button
                      type="button"
                      className="dangerBtn noteAction"
                      onClick={() => requestDeleteNote(item.id, item.title)}
                    >
                      Delete
                    </button>
                  </div>
                </li>
              ))
            ) : (
              <li className="emptyNote">No notes yet</li>
            )}
          </ul>

          {filteredNotes.length > NOTES_PER_PAGE ? (
            <div className="paginationRow">
              <button
                type="button"
                className="noteAction"
                onClick={() => setCurrentPage((prev) => Math.max(1, prev - 1))}
                disabled={currentPage === 1}
              >
                Prev
              </button>
              <span>
                Page {currentPage} / {totalPages}
              </span>
              <button
                type="button"
                className="noteAction"
                onClick={() =>
                  setCurrentPage((prev) => Math.min(totalPages, prev + 1))
                }
                disabled={currentPage === totalPages}
              >
                Next
              </button>
            </div>
          ) : null}
        </aside>

        {isCreatingNewNote && (
          <div className="modalOverlay">
            <section
              className="creatorCard"
              onClick={(e) => e.stopPropagation()}
            >
              <button
                type="button"
                className="closeBtn"
                onClick={() => setIsCreatingNewNote(false)}
              >
                ✕
              </button>
              <h1>Create New Note</h1>
              <form className="creatorForm" onSubmit={handleCreateNote}>
                <input
                  type="text"
                  placeholder="Enter file name"
                  value={noteTitle}
                  onChange={(event) => setNoteTitle(event.target.value)}
                  autoComplete="off"
                  required
                />
                <small className="fieldHint">
                  Use a descriptive name so your team can find it quickly.
                </small>

                <textarea
                  rows="7"
                  placeholder="Write your encrypted note here"
                  value={noteText}
                  onChange={(event) => setNoteText(event.target.value)}
                  required
                />
                <small className="fieldHint">
                  This content is encrypted before storage and sharing.
                </small>

                <label className="fileField">
                  Secure file attachment (optional, up to 200KB)
                  <input
                    type="file"
                    onChange={(event) =>
                      setNoteAttachment(event.target.files?.[0] || null)
                    }
                  />
                  {noteAttachment ? (
                    <small>
                      Selected: {noteAttachment.name} (
                      {Math.ceil(noteAttachment.size / 1024)} KB)
                    </small>
                  ) : null}
                </label>

                <div className="twoCol">
                  <label>
                    Choose security method
                    <select
                      value={securityMethod}
                      onChange={(event) =>
                        setSecurityMethod(event.target.value)
                      }
                    >
                      {SECURITY_METHODS.map((option) => (
                        <option key={option} value={option}>
                          {option}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label>
                    Delete timer
                    <select
                      value={ttlMinutes}
                      onChange={(event) =>
                        setTtlMinutes(Number(event.target.value))
                      }
                    >
                      {TTL_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>
                          {option.label}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>

                <input
                  type={showCreatePassKey ? "text" : "password"}
                  placeholder="Set pass key"
                  value={passKey}
                  onChange={(event) => setPassKey(event.target.value)}
                  autoComplete="new-password"
                />
                <small className="fieldHint">
                  Optional but recommended for sensitive notes.
                </small>

                <div className="inlineActionRow">
                  <button
                    type="button"
                    className="noteAction"
                    onClick={() => setShowCreatePassKey((prev) => !prev)}
                  >
                    {showCreatePassKey ? "Hide passkey" : "Show passkey"}
                  </button>
                  {passKey ? (
                    <span className="strengthText">
                      Strength: {passKeyStrength.label}
                    </span>
                  ) : null}
                </div>

                <div className="strengthMeter" aria-hidden="true">
                  <span style={{ width: `${passKeyStrength.pct}%` }} />
                </div>

                <div className="toggleGrid">
                  <label>
                    <input
                      type="checkbox"
                      checked={oneTimeView}
                      onChange={(event) => setOneTimeView(event.target.checked)}
                    />
                    One-time view (self-destruct after open)
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={requiresVerifiedEmail}
                      onChange={(event) =>
                        setRequiresVerifiedEmail(event.target.checked)
                      }
                    />
                    Require verified email before viewing
                  </label>
                </div>

                <button
                  type="submit"
                  className="cta"
                  disabled={!user || isCreating}
                >
                  {isCreating ? "Creating..." : "Create Note"}
                </button>
              </form>

              {createdLink ? (
                <div className="linkBox">
                  <p>Share link (contains decryption key in URL fragment)</p>
                  <textarea readOnly rows="3" value={createdLink} />
                  <button
                    type="button"
                    onClick={handleCopyLink}
                    disabled={isCopyingLink}
                  >
                    {isCopyingLink
                      ? "Copying..."
                      : copied
                        ? "Copied"
                        : "Copy Link"}
                  </button>
                </div>
              ) : null}
            </section>
          </div>
        )}

        {!isCreatingNewNote &&
          (hashData.noteId || loadState.status !== "idle") && (
            <section className="viewerCard">
              <h3>Shared Note Viewer</h3>
              {loadState.status === "loading" ? (
                <p>Decrypting note...</p>
              ) : null}
              {loadState.status === "expired" ? (
                <>
                  <p className="errorText">{loadState.message}</p>
                  {user && loadState.ownerUid === user.uid ? (
                    <button type="button" onClick={handleDeleteLoadedNote}>
                      Delete expired note
                    </button>
                  ) : null}
                </>
              ) : null}
              {loadState.status === "error" ? (
                <p className="errorText">{loadState.message}</p>
              ) : null}
              {loadState.status === "ready" ? (
                <>
                  <p>
                    <strong>{loadState.title}</strong>
                  </p>
                  {loadState.message ? (
                    <p className="infoText">{loadState.message}</p>
                  ) : null}
                  {loadState.expiresAt ? (
                    <p>Expires at {loadState.expiresAt.toLocaleString()}</p>
                  ) : null}
                  {privacyShield ? (
                    <div className="privacyShield">
                      <p>
                        ⚠️ This is a secure, protected view. Sensitive content
                        is hidden until you proceed.
                      </p>
                      <ul style={{ margin: "0.6rem 0", paddingLeft: "1.2rem" }}>
                        <li style={{ fontSize: "0.9rem", color: "#2f4256" }}>
                          Screenshots are blocked
                        </li>
                        <li style={{ fontSize: "0.9rem", color: "#2f4256" }}>
                          Copy/paste is disabled
                        </li>
                        <li style={{ fontSize: "0.9rem", color: "#2f4256" }}>
                          Screen recording tools are blocked
                        </li>
                      </ul>
                      <button
                        type="button"
                        onClick={() => setPrivacyShield(false)}
                        style={{ alignSelf: "start" }}
                      >
                        🔓 Reveal content
                      </button>
                    </div>
                  ) : null}
                  <div
                    className="secureContent"
                    data-watermark={`${user?.email || "secure-view"} • ${loadState.noteId || "note"}`}
                  >
                    <pre
                      className={privacyShield ? "maskedText" : ""}
                      onContextMenu={(event) => event.preventDefault()}
                    >
                      {loadState.plaintext}
                    </pre>
                  </div>
                  <button
                    type="button"
                    onClick={handleDownloadLoadedNote}
                    disabled={isDownloadingText}
                  >
                    {isDownloadingText ? "Downloading..." : "Download .txt"}
                  </button>
                  {loadState.attachment ? (
                    <button
                      type="button"
                      onClick={handleDownloadAttachment}
                      disabled={isDownloadingAttachment}
                    >
                      {isDownloadingAttachment
                        ? "Downloading attachment..."
                        : `Download attachment (${loadState.attachment.originalName})`}
                    </button>
                  ) : null}
                  {user && loadState.ownerUid === user.uid ? (
                    <button type="button" onClick={handleDeleteLoadedNote}>
                      Delete now
                    </button>
                  ) : null}

                  <section className="logsPanel">
                    <h4>Access Logs</h4>
                    {noteEvents.length ? (
                      <ul>
                        {noteEvents.map((event) => (
                          <li key={event.id}>
                            <strong>{event.eventType}</strong> - {event.outcome}
                            <br />
                            <small>
                              {event.at?.toDate?.()?.toLocaleString?.() ||
                                "just now"}
                              {event.actorEmail
                                ? ` by ${event.actorEmail}`
                                : ""}
                            </small>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="emptyNote">No access logs yet.</p>
                    )}
                  </section>
                </>
              ) : null}
            </section>
          )}

        {!isCreatingNewNote &&
          !hashData.noteId &&
          loadState.status === "idle" && (
            <section className="emptyState">
              <div className="emptyStateCard">
                <div className="emptyIcon" aria-hidden="true">
                  🔐
                </div>
                <h3>No note selected</h3>
                <p>
                  Select a note from the sidebar or create a new encrypted note.
                </p>
                <button
                  type="button"
                  className="cta"
                  onClick={() => setIsCreatingNewNote(true)}
                >
                  Create your first note
                </button>
              </div>
            </section>
          )}

        {passKeyPrompt.visible && (
          <div className="modalOverlay">
            <div className="passKeyModal" onClick={(e) => e.stopPropagation()}>
              <button
                type="button"
                className="closeBtn"
                onClick={() => {
                  setPassKeyPrompt({
                    visible: false,
                    noteId: "",
                    encodedKey: "",
                    noteData: null,
                  });
                  setPassKeyInput("");
                }}
              >
                ✕
              </button>
              <h2>This note is protected</h2>
              <p>Enter the pass key to view this note:</p>
              <div className="passKeyInputRow">
                <input
                  type={showUnlockPassKey ? "text" : "password"}
                  placeholder="Enter pass key"
                  value={passKeyInput}
                  onChange={(e) => setPassKeyInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handlePassKeySubmit()}
                />
                <button
                  type="button"
                  className="noteAction"
                  onClick={() => setShowUnlockPassKey((prev) => !prev)}
                >
                  {showUnlockPassKey ? "Hide" : "Show"}
                </button>
              </div>
              <button
                type="button"
                className="cta"
                onClick={handlePassKeySubmit}
                disabled={isUnlockingNote}
              >
                {isUnlockingNote ? "Decrypting..." : "Unlock Note"}
              </button>
            </div>
          </div>
        )}

        {renameState.open ? (
          <div className="modalOverlay">
            <section
              className="passKeyModal"
              onClick={(e) => e.stopPropagation()}
            >
              <h2>Rename Note</h2>
              <form className="creatorForm" onSubmit={handleRenameNote}>
                <input
                  type="text"
                  value={renameState.title}
                  onChange={(event) =>
                    setRenameState((prev) => ({
                      ...prev,
                      title: event.target.value,
                      error: "",
                    }))
                  }
                />
                {renameState.error ? (
                  <p className="errorText">{renameState.error}</p>
                ) : null}
                <div className="authActions">
                  <button
                    type="button"
                    className="ghost"
                    onClick={() =>
                      setRenameState({
                        open: false,
                        noteId: "",
                        title: "",
                        busy: false,
                        error: "",
                      })
                    }
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="cta"
                    disabled={renameState.busy}
                  >
                    {renameState.busy ? "Saving..." : "Save"}
                  </button>
                </div>
              </form>
            </section>
          </div>
        ) : null}

        {deleteState.open ? (
          <div className="modalOverlay">
            <section
              className="passKeyModal"
              onClick={(e) => e.stopPropagation()}
            >
              <h2>Delete Note?</h2>
              <p>
                This action cannot be undone. "{deleteState.title}" will be
                permanently removed.
              </p>
              <div className="authActions">
                <button
                  type="button"
                  className="ghost"
                  onClick={() =>
                    setDeleteState({
                      open: false,
                      noteId: "",
                      title: "",
                      busy: false,
                    })
                  }
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="dangerBtn"
                  onClick={handleConfirmDeleteNote}
                  disabled={deleteState.busy}
                >
                  {deleteState.busy ? "Deleting..." : "Delete"}
                </button>
              </div>
            </section>
          </div>
        ) : null}
      </section>
    </main>
  );
}

export default App;
