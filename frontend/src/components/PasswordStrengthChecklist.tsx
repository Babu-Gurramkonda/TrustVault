import { CheckCircle2, Circle } from "lucide-react";
import { evaluatePasswordStrength } from "../utils/passwordStrength";
import "./PasswordStrengthChecklist.css";

export function PasswordStrengthChecklist({ password }: { password: string }) {
  const { checks, passedCount, level, label } = evaluatePasswordStrength(password);

  return (
    <div className="pw-strength-box" aria-live="polite">
      <div className="pw-strength-head">
        <span>Password strength</span>
        <span className={`pw-strength-label ${level}`}>{label}</span>
      </div>
      <div className="pw-strength-track" aria-hidden="true">
        {[1, 2, 3, 4, 5].map((step) => (
          <span
            key={step}
            className={`pw-strength-seg ${passedCount >= step ? `active ${level}` : ""}`}
          />
        ))}
      </div>
      <ul className="pw-checklist">
        {checks.map((item) => (
          <li key={item.key} className={`pw-check-item ${item.met ? "met" : ""}`}>
            {item.met ? (
              <CheckCircle2 size={13} color="var(--success)" aria-hidden="true" />
            ) : (
              <Circle size={13} color="var(--text-subtle)" aria-hidden="true" />
            )}
            <span>{item.label}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
