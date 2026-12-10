import { Moon, Sun } from "lucide-react";
import { useTheme } from "../context/ThemeContext";

export function ThemeToggle({ className = "" }: { className?: string }) {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";
  const nextLabel = isDark ? "Switch to light mode" : "Switch to dark mode";

  return (
    <button
      type="button"
      className={`btn btn-secondary btn-sm theme-toggle-btn ${className}`.trim()}
      onClick={toggleTheme}
      aria-label={nextLabel}
      aria-pressed={!isDark}
      title={nextLabel}
    >
      <span className="theme-toggle-icon" aria-hidden="true">
        {isDark ? <Sun size={15} /> : <Moon size={15} />}
      </span>
      <span className="theme-toggle-label">{isDark ? "Light" : "Dark"}</span>
    </button>
  );
}
