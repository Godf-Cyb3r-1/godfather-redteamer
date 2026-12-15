import Ajv2020Module from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";
import findingSchema from "./finding.schema.json" with { type: "json" };
const Ajv2020 = Ajv2020Module.default || Ajv2020Module;
const addFormats = addFormatsModule.default || addFormatsModule;
const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);
const validate = ajv.compile(findingSchema);
export function validateFinding(value) {
    if (validate(value)) {
        return { valid: true, errors: [] };
    }
    return {
        valid: false,
        errors: (validate.errors ?? []).map(formatAjvError),
    };
}
function formatAjvError(error) {
    const path = error.instancePath || "finding";
    if (error.keyword === "required") {
        return `${path}: missing required property "${String(error.params.missingProperty)}"`;
    }
    if (error.keyword === "additionalProperties") {
        return `${path}: unexpected property "${String(error.params.additionalProperty)}"`;
    }
    return `${path}: ${error.message ?? "invalid value"}`;
}
//# sourceMappingURL=validateFinding.js.map