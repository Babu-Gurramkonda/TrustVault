export interface PasswordRequirementCheck {
  key: string;
  label: string;
  met: boolean;
}

export type PasswordStrengthLevel = "empty" | "weak" | "fair" | "good" | "strong";

export interface PasswordStrengthResult {
  checks: PasswordRequirementCheck[];
  passedCount: number;
  totalCount: number;
  isStrong: boolean;
  level: PasswordStrengthLevel;
  label: string;
}

const PASSWORD_RULES = [
  {
    key: "minLength",
    label: "Minimum 8 characters",
    test: (pw: string) => pw.length >= 8,
    error: "Password must be at least 8 characters long",
  },
  {
    key: "uppercase",
    label: "At least one uppercase letter (A-Z)",
    test: (pw: string) => /[A-Z]/.test(pw),
    error: "Password must include at least one uppercase letter",
  },
  {
    key: "lowercase",
    label: "At least one lowercase letter (a-z)",
    test: (pw: string) => /[a-z]/.test(pw),
    error: "Password must include at least one lowercase letter",
  },
  {
    key: "number",
    label: "At least one number (0-9)",
    test: (pw: string) => /[0-9]/.test(pw),
    error: "Password must include at least one number",
  },
  {
    key: "special",
    label: "At least one special character (!@#$...)",
    test: (pw: string) => /[^A-Za-z0-9\s]/.test(pw),
    error: "Password must include at least one special character",
  },
] as const;

export function evaluatePasswordStrength(password: string): PasswordStrengthResult {
  const checks = PASSWORD_RULES.map((rule) => ({
    key: rule.key,
    label: rule.label,
    met: rule.test(password),
  }));
  const passedCount = checks.filter((c) => c.met).length;
  const totalCount = checks.length;

  if (!password) {
    return { checks, passedCount: 0, totalCount, isStrong: false, level: "empty", label: "Empty" };
  }
  if (passedCount <= 2) {
    return { checks, passedCount, totalCount, isStrong: false, level: "weak", label: "Weak" };
  }
  if (passedCount === 3) {
    return { checks, passedCount, totalCount, isStrong: false, level: "fair", label: "Fair" };
  }
  if (passedCount === 4) {
    return { checks, passedCount, totalCount, isStrong: false, level: "good", label: "Good" };
  }
  return { checks, passedCount, totalCount, isStrong: true, level: "strong", label: "Strong" };
}

export function getPasswordValidationError(password: string): string | null {
  if (password.length > 128) {
    return "Password must not exceed 128 characters";
  }
  if (password.trim() !== password || !password.trim()) {
    return "Password must not start or end with whitespace";
  }
  for (const rule of PASSWORD_RULES) {
    if (!rule.test(password)) {
      return rule.error;
    }
  }
  return null;
}
