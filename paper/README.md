# Tests That Guard the Bug — IEEE TSE draft

## Build
    cd scripts && python3 figs.py && python3 tables.py && python3 check.py && cd ..
    latexmk -pdf main.tex

- `scripts/data.py` holds every number in the paper, copied from vet.md, fix.md, detect.md and the RQ4 reports. Edit numbers there only.
- `figs.py` builds the plots, and `tables.py` builds `tables/*.tex` plus `tables/numbers.tex` (the macros the text uses).
- `check.py` fails if main.tex contains a decimal number that is not in data.py.
- The two TikZ diagrams live in `figs/src/`. Build them with `pdflatex motivation.tex` and `pdflatex pipeline.tex`, then copy the PDFs to `figs/`.

## Still pending (red [PENDING]/tbd or orange † in the PDF)
1. RQ4: a second rater's labels and κ for the 80-commit sample (out/rq4_labels_pass2.md).
2. Co-authors, funding and the replication-package DOI.

## Since Nov 13, 2026
- `reports/` holds the study reports copied from Roihu (vet.md, fix.md, theory.md, rq4.md, unlock.md, unlock_validate.md,
  weighted.md). `scripts/data.py` parses them through `scripts/reports.py`; to update the paper after a re-run, replace
  the report files and rebuild.
- `GO_FIX_PROVISIONAL` in data.py marks every fix number that includes Go episodes (orange dagger) until the Go
  re-validation (fixcheck / fixpurge / re-run) is done. Set it to False when the re-run reports are in.
- `supplement.tex` builds the supplementary tables from `supp/`.
- The TikZ figures read `tables/numbers.tex`; rebuild them after `tables.py` (`cd figs/src && pdflatex motivation.tex && pdflatex pipeline.tex && cp *.pdf ..`).
