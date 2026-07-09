"""Budget accounting + progress scoring for the planner (Part 3/6/8).

Two jobs:
  1. Budget — a wall-clock / attempt / token ceiling the planner checks before every
     attempt, so a hard challenge stops cleanly instead of burning the session.
  2. progress_score — replaces the planner's boolean stagnation flag with a real
     number (new tools + new findings + a flag candidate appearing), so escalation
     fires on *lack of progress*, not just an exact repeat.

