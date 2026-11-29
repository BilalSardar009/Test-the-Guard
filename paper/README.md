# Paper sources: Tests That Guard the Bug (IEEE TSE)

## Build

    cd scripts
    python3 figs.py        # plots in ../figs/
    python3 tables.py      # ../tables/*.tex, ../tables/numbers.tex (number macros), ../supp/*.tex (supplement tables)
    python3 check.py       # fails if main.tex contains a decimal that does not come from the reports
    python3 site_data.py   # ../docs/index.html (project page) from site/template.html
    cd ..
    latexmk -pdf main.tex
    latexmk -pdf supplement.tex

The two TikZ diagrams in `figs/src/` read `tables/numbers.tex`. Rebuild them after `tables.py`:
`cd figs/src && pdflatex motivation.tex && pdflatex pipeline.tex && cp motivation.pdf pipeline.pdf ..`

## Where the numbers come from

- `reports/` holds the study reports produced on the cluster (`vet.md`, `fix.md`, `theory.md`, `unlock.md`,
  `unlock_validate.md`, `rq4*.md`, `e6/`, `e7.md`, `e9.md`, `reverts.md`, `weighted.md`).
- `scripts/reports.py` parses them, `scripts/data.py` holds every number, and `tables.py` turns them into tables and
  macros. To update the paper after a re-run, replace the report files and rebuild. Never type a number into the text.
- `data/` holds the human labels: RQ4 (two raters plus consensus, `data/rq4/`), E9 (`data/e9/`) and the compact E6 fix
  episodes used for the task-clustered analysis (`e6_cluster.py`).
- `supplement.tex` builds the supplementary tables from `supp/` and adds the figures for results that the paper
  reports in tables. The same tables can be explored, filtered and downloaded as CSV on the project page (`docs/`).
