"""Budget accounting + progress scoring for the planner (Part 3/6/8).

Two jobs:
  1. Budget — a wall-clock / attempt / token ceiling the planner checks before every
     attempt, so a hard challenge stops cleanly instead of burning the session.
  2. progress_score — replaces the planner's boolean stagnation flag with a real
