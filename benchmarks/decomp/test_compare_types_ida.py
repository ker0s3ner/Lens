import unittest

from compare_types_ida import category, lens_signature, lens_signature_types, measure, paired_summary, qualified_category, source_qualified, split_arguments


class TypeComparisonTests(unittest.TestCase):
    def test_categories(self):
        for text, expected in (("unsigned int", "u32"), ("const int8_t *p", "ptr:i8"),
                               ("const int32_t **p", "ptr:ptr:i32"),
                               ("double *p", "ptr:f64"), ("float", "f32"),
                               ("int (__cdecl *)(int)", "callback"),
                               ("int (*f)(int, int)", "callback"), ("__int16 *", "ptr:i16")):
            with self.subTest(text=text):
                self.assertEqual(category(text), expected)

    def test_nested_arguments(self):
        self.assertEqual(split_arguments("int (*f)(int, int), int a, int b"),
                         ["int (*f)(int, int)", "int a", "int b"])
        self.assertEqual(lens_signature("int _lens_corpus_apply(int (*f)(int, int), int a, int b)\n{",
                                        "lens_corpus_apply"), ["i32", "callback", "i32", "i32"])

    def test_missing_and_extra_arguments(self):
        self.assertFalse(measure(["i32", "i32"], None)["exact_signature"])
        self.assertFalse(measure(["i32"], ["i32", "i32"])["arity_correct"])

    def test_signature_after_helpers_and_records(self):
        output = """static uint64_t helper(uint64_t x) {
    return x;
}
struct Record { int value; };
int target(int (*callback)(int, int),
           const int *value)
{
    return callback(*value, 1);
}
"""
        self.assertEqual(lens_signature(output, "target"), ["i32", "callback", "ptr:i32"])
        self.assertIsNone(lens_signature_types("int target(int x);\n", "target"))
        self.assertIsNone(lens_signature_types("    return target(1);\n", "target"))

    def test_paired_results_use_the_same_signatures(self):
        good = measure(["i32", "i32"], ["i32", "i32"])
        miss = measure(["i32", "i32"], None)
        result = paired_summary([(good, good), (good, miss), (miss, good), (miss, miss)])
        self.assertEqual(result, {"signatures": 4, "both_exact": 1, "lens_only_exact": 1,
                                  "ida_only_exact": 1, "neither_exact": 1,
                                  "lens_correct_slots": 4, "ida_correct_slots": 4, "total_slots": 8})
        self.assertIsNone(paired_summary([(good, None)]))
        self.assertIsNone(paired_summary([]))

    def test_qualified_pointer_and_callback_details(self):
        self.assertEqual(qualified_category("const int **p"), "ptr:ptr:const:i32")
        self.assertEqual(qualified_category("int * const p"), "ptr:i32")
        self.assertEqual(qualified_category("int * const *p"), "ptr:const:ptr:i32")
        self.assertEqual(qualified_category("const int * volatile *p"), "ptr:volatile:ptr:const:i32")
        self.assertEqual(qualified_category("int (__cdecl *)(int, unsigned int)"), "callback:i32(i32,u32)")
        self.assertEqual(qualified_category("void (*f)(const int *, ...)"), "callback:void(ptr:const:i32,...)")
        self.assertEqual(source_qualified("nested", ["i32", "ptr:ptr:i32"]),
                         ["i32", "ptr:ptr:const:i32"])
        self.assertEqual(source_qualified("apply", ["i32", "callback", "i32", "i32"]),
                         ["i32", "callback:i32(i32,i32)", "i32", "i32"])


if __name__ == "__main__":
    unittest.main()
