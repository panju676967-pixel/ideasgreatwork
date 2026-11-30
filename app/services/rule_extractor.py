import re

from app.schemas.offer import ExtractedOfferData


def extract_with_rules(text: str) -> tuple[ExtractedOfferData, float]:
    """
    Fallback rule-based and regex extractor when Gemini API is unavailable or times out.
    Parses key recruitment fields from unstructured document text.
    """
    data = {}
    lines = [line.strip() for line in text.splitlines() if line.strip()]

    # 1. Company Name: inspect document header lines first
    found_company = None
    for line in lines[:5]:
        line_clean = line.strip(" ,-")
        if any(term in line.lower() for term in [
            "technologies", "solutions", "corp", "inc.", "inc", "llc",
            "ltd.", "ltd", "limited", "services", "career", "company"
        ]):
            if len(line_clean.split()) <= 7 and not line_clean.lower().startswith("dear"):
                found_company = re.sub(
                    r"^(?:company(?:\s+name)?|organization|employer)\s*[:\-]\s*", "", line_clean, flags=re.IGNORECASE
                ).strip() or line_clean
                break

    if not found_company:
        explicit_match = re.search(r"(?:company|organization)\s*[:\-]\s*([A-Za-z0-9&., ]{2,50})", text, re.IGNORECASE)
        if explicit_match:
            found_company = explicit_match.group(1).split("\n")[0].strip()

    if not found_company:
        at_match = re.search(r"\b(?:at|from)\s+([A-Z][A-Za-z0-9&., ]{2,40}?(?:\s+(?:Inc\.|LLC|Corp\.|Technologies|Solutions|Services|Ltd\.|Limited)))", text)
        if at_match:
            found_company = at_match.group(1).strip()

    data["company_name"] = found_company if found_company else (lines[0] if lines else "Unknown Company")

    # 2. Role / Position (single-line only)
    role_match = re.search(
        r"(?:position|role|designation|title|appointed as|job title)\s*[:\-]?\s*([A-Za-z0-9\s\-/]{3,50})",
        text,
        re.IGNORECASE,
    )
    if role_match:
        data["role"] = role_match.group(1).strip().split("\n")[0].strip()
    else:
        data["role"] = "Software Engineer" if "software" in text.lower() else "Offer Recipient"

    # 3. CTC / Total Compensation
    ctc_match = re.search(
        r"(?:ctc|total\s*(?:compensation|remuneration|package)|annual\s*(?:ctc|salary|package))\s*[:\-]?\s*([$₹€£]?[0-9,]+(?:\.[0-9]+)?\s*(?:LPA|PA|per\s*annum|USD|INR|EUR|k)?|\$[0-9,]+)",
        text,
        re.IGNORECASE,
    )
    if ctc_match:
        data["ctc"] = ctc_match.group(1).strip().split("\n")[0].strip()
    else:
        salary_match = re.search(r"(?:salary)\s*[:\-]?\s*([$₹€£]?[0-9,]+(?:\.[0-9]+)?\s*(?:per\s*annum|annual|LPA)?)", text, re.IGNORECASE)
        if salary_match:
            data["ctc"] = salary_match.group(1).strip()
        else:
            dollar_match = re.search(r"(\$[0-9,]+(?:\s*per\s*annum)?)", text)
            if dollar_match:
                data["ctc"] = dollar_match.group(1).strip()

    # 4. Base Salary
    base_match = re.search(
        r"(?:base\s*(?:salary|pay)|basic\s*(?:salary|pay))\s*[:\-]?\s*([$₹€£]?[0-9,]+(?:\.[0-9]+)?\s*(?:LPA|PA|per\s*annum|USD|INR|k)?)",
        text,
        re.IGNORECASE,
    )
    if base_match:
        data["base_salary"] = base_match.group(1).strip().split("\n")[0].strip()

    # 5. Variable Pay / Bonus
    var_match = re.search(
        r"(?:variable\s*(?:pay|component|bonus)|performance\s*bonus|annual\s*bonus)\s*[:\-]?\s*([$₹€£]?[0-9,]+(?:\.[0-9]+)?%?|\b[0-9]+%)",
        text,
        re.IGNORECASE,
    )
    if var_match:
        data["variable_pay"] = var_match.group(1).strip().split("\n")[0].strip()

    # 6. Joining Date
    joining_match = re.search(
        r"(?:joining\s*date|date\s*of\s*joining|start\s*date|effective\s*from)\s*[:\-]?\s*([A-Za-z0-9,\s\-/]{6,25})",
        text,
        re.IGNORECASE,
    )
    if joining_match:
        data["joining_date"] = joining_match.group(1).strip().split("\n")[0].strip()

    # 7. Location
    loc_match = re.search(
        r"(?:location|work\s*location|base\s*office|place\s*of\s*work)\s*[:\-]?\s*([A-Za-z\s,]{3,40})",
        text,
        re.IGNORECASE,
    )
    if loc_match:
        data["location"] = loc_match.group(1).strip().split("\n")[0].strip()

    # 8. HR Email
    email_match = re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text)
    if email_match:
        data["hr_email"] = email_match.group(0).strip()

    # 9. HR Name
    hr_match = re.search(
        r"(?:sincerely|regards|talent\s*acquisition|hr\s*manager|recruiter|contact\s*:\s*)\s*,?\s*\n\s*([A-Za-z\s.]{3,35})",
        text,
        re.IGNORECASE,
    )
    if hr_match:
        candidate_name = hr_match.group(1).strip().split("\n")[0].strip()
        if len(candidate_name) > 2:
            data["hr_name"] = candidate_name

    # 10. Offer Date
    date_match = re.search(
        r"(?:date\s*[:\-]|dated\s*[:\-]?)\s*([A-Za-z0-9,\s\-/]{6,25})",
        text,
        re.IGNORECASE,
    )
    if date_match:
        data["offer_date"] = date_match.group(1).strip().split("\n")[0].strip()

    # Calculate confidence based on extracted field richness
    matched_count = sum(1 for k, v in data.items() if v and v != "Unknown Company" and v != "Offer Recipient")
    confidence = round(min(1.0, max(0.4, matched_count / 8.0)), 2)

    extracted_obj = ExtractedOfferData(**data)
    return extracted_obj, confidence
