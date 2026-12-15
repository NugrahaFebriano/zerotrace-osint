export function scoreToGrade(score: number): string {
  if (score <= 12) return "A+";
  if (score <= 25) return "A";
  if (score <= 40) return "B";
  if (score <= 58) return "C";
  if (score <= 75) return "D";
  return "F";
}
