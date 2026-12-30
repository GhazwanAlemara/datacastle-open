import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from datacastle_open import cli
from datacastle_open.engine import reconcile_3way_freight


class ReconcileCSVTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.invoice = Path(temp.name) / "invoice.csv"
        self.packing = Path(temp.name) / "packing.CSV"
        self.invoice.write_text(
            'sku,description,quantity,unitPrice,totalValue,weightKg,tariffCode\r\n'
            '0007,"Ring, Ø 5",4,2.50,,0.3,01012100\r\n',
            encoding="utf-8-sig",
            newline="",
        )
        self.packing.write_text("sku,quantity,grossWeightKg,hsCode\n0007,3,0.3,01012100\n", encoding="utf-8")

    def run_reconcile(self) -> dict:
        args = ["reconcile", "--invoice", str(self.invoice), "--packing", str(self.packing)]
        self.out, self.err = io.StringIO(), io.StringIO()
        with (
            patch.object(cli, "_load_saved_api_key", return_value=""),
            patch.object(cli, "generate_tamper_evident_seal", return_value={}),
            redirect_stdout(self.out),
            redirect_stderr(self.err),
        ):
            self.assertEqual(cli.main(args), 0)
        return json.loads(self.out.getvalue())["result"]

    def test_csv_preserves_text_and_parses_numbers(self) -> None:
        self.assertEqual(cli.load_line_items(self.invoice), [{
            "sku": "0007", "description": "Ring, Ø 5", "quantity": 4, "unitPrice": 2.5,
            "weightKg": 0.3, "tariffCode": "01012100",
        }])

    def test_multiple_rows_with_description_only_and_zero_quantity(self) -> None:
        self.invoice.write_text(
            'description,quantity,totalValue\n"Part A\nNew",0,0\n\nPart B,1.5,3.75\n',
            encoding="utf-8",
            newline="",
        )
        self.assertEqual(cli.load_line_items(self.invoice), [
            {"description": "Part A\nNew", "quantity": 0, "totalValue": 0},
            {"description": "Part B", "quantity": 1.5, "totalValue": 3.75},
        ])

    def test_csv_and_mixed_inputs_match_json(self) -> None:
        invoice = [{"sku": "0007", "description": "Ring, Ø 5", "quantity": 4, "unitPrice": 2.5,
                    "weightKg": 0.3, "tariffCode": "01012100"}]
        packing = [{"sku": "0007", "quantity": 3, "grossWeightKg": 0.3, "hsCode": "01012100"}]
        expected = reconcile_3way_freight(invoice, packing)
        self.assertEqual(self.run_reconcile(), expected)
        self.packing = self.packing.with_suffix(".json")
        self.packing.write_text(json.dumps(packing), encoding="utf-8")
        self.assertEqual(self.run_reconcile(), expected)

    def test_invalid_rows_report_the_file_and_line(self) -> None:
        for row in ("A,NaN", "B,many", "C,", ",2", "D,1,2", "E", 'F,"2'):
            with self.subTest(row=row):
                self.packing.write_text("sku,quantity\n" + row, encoding="utf-8")
                with self.assertRaises(SystemExit) as error:
                    self.run_reconcile()
                self.assertEqual(error.exception.code, 2)
                self.assertIn("packing.CSV:2", self.err.getvalue())
                self.assertEqual(self.out.getvalue(), "")

    def test_incomplete_exports_fail_instead_of_reconciling_empty_lists(self) -> None:
        for csv_text in ("", "sku,quantity\n", "sku,quantity,quantity\nA,1,2", "sku,qty\nA,1"):
            with self.subTest(csv_text=csv_text):
                self.invoice.write_text(csv_text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "invoice.csv"):
                    cli.load_line_items(self.invoice)
