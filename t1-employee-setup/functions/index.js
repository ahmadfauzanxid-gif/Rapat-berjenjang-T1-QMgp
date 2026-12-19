
const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore } = require("firebase-admin/firestore");

initializeApp();

const REGION = "asia-southeast2";
const ADMIN_UID = "rZMa8JiXRxS6xhZHxPZveaEZLjD3";
const PROJECT_ROOT = `dashboardT1/${ADMIN_UID}`;
const EMPLOYEE_EMAIL_DOMAIN = "karyawan-t1.firebaseapp.com";
const INITIAL_PASSWORD = "123456";

function requireAdmin(request) {
  if (!request.auth || request.auth.uid !== ADMIN_UID) {
    throw new HttpsError(
      "permission-denied",
      "Hanya Admin Dashboard T1 yang boleh membuat akun."
    );
  }
}

function normalizeCard(value) {
  const card = String(value ?? "").trim().replace(/\s+/g, "");
  if (!/^\d{5,20}$/.test(card)) return null;
  return card;
}

exports.provisionEmployeeAccounts = onCall(
  { region: REGION },
  async (request) => {
    requireAdmin(request);

    const db = getFirestore();
    const auth = getAuth();
    const snap = await db
      .collection(PROJECT_ROOT)
      .collection("employees")
      .get();

    let created = 0;
    let existing = 0;
    let skipped = 0;
    const errors = [];

    for (const employeeDoc of snap.docs) {
      const employee = employeeDoc.data();
      const card = normalizeCard(employee.card);

      if (!card || !employee.name) {
        skipped++;
        continue;
      }

      const email = `${card}@${EMPLOYEE_EMAIL_DOMAIN}`;
      let user;
      let isNew = false;

      try {
        user = await auth.getUserByEmail(email);
        existing++;
      } catch (error) {
        if (error.code !== "auth/user-not-found") {
          errors.push({ card, message: error.message });
          continue;
        }

        try {
          user = await auth.createUser({
            email,
            password: INITIAL_PASSWORD,
            displayName: String(employee.name).trim(),
            disabled: false
          });
          isNew = true;
          created++;
        } catch (createError) {
          errors.push({ card, message: createError.message });
          continue;
        }
      }

      try {
        if (user.uid === ADMIN_UID) {
          skipped++;
          continue;
        }

        const latest = await auth.getUser(user.uid);
        const priorClaims = latest.customClaims || {};

        await auth.setCustomUserClaims(user.uid, {
          ...priorClaims,
          role: "employee",
          adminUid: ADMIN_UID,
          mustChangePassword: isNew
            ? true
            : priorClaims.mustChangePassword === true
        });

        await db.collection("employeeDirectory").doc(user.uid).set({
          card,
          name: String(employee.name).trim(),
          employeeDocId: employeeDoc.id,
          updatedAt: new Date()
        }, { merge: true });

      } catch (claimError) {
        errors.push({ card, message: claimError.message });
      }
    }

    return { total: snap.size, created, existing, skipped, errors };
  }
);

exports.completeEmployeePasswordChange = onCall(
  { region: REGION },
  async (request) => {
    if (!request.auth) {
      throw new HttpsError("unauthenticated", "Silakan login kembali.");
    }

    const auth = getAuth();
    const user = await auth.getUser(request.auth.uid);

    if (
      user.uid === ADMIN_UID ||
      user.customClaims?.role !== "employee" ||
      user.customClaims?.adminUid !== ADMIN_UID
    ) {
      throw new HttpsError(
        "permission-denied",
        "Akun bukan akun karyawan Dashboard T1."
      );
    }

    await auth.setCustomUserClaims(user.uid, {
      ...user.customClaims,
      role: "employee",
      adminUid: ADMIN_UID,
      mustChangePassword: false
    });

    return { ok: true };
  }
);
