from datetime import date


def calculate_age_cutoff(minimum_age: int, current_date: date | None = None) -> date:
    """
    Calculate the latest DOB that satisfies the required minimum age.

    Example:
        Today: November 15, 2026
        Minimum age: 18
        Cutoff: November 15, 2008
    """

    if minimum_age < 0:
        raise ValueError("Minimum age cannot be negative.")

    # Use today's date unless a specific date is provided for testing.
    if current_date is None:
        current_date = date.today()
    cutoff_year = current_date.year - minimum_age

    try:
        cutoff = current_date.replace(year=cutoff_year)

    # Handle February 29 when the cutoff year is not a leap year.
    except ValueError:
        cutoff = date(cutoff_year,2,   28 )

    return cutoff


if __name__ == "__main__":

    minimum_age = 18
    cutoff = calculate_age_cutoff(minimum_age)

    print("\nMinimum age:")
    print(minimum_age)

    print("\nToday's date:")
    print(date.today())

    print("\nDOB cutoff:")
    print(cutoff)