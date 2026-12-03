//! Request validation trait mirroring Jakarta Bean Validation (`@Valid`, `@NotNull`, `@NotEmpty`).

use crate::error::AppError;

pub trait ValidateRequest {
    fn validate(&self) -> Result<(), AppError>;
}

pub fn require_not_empty_str(field: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(AppError::client(format!(
            "Validation failed: '{field}' must not be empty"
        )));
    }
    Ok(())
}

pub fn require_not_empty_slice<T>(field: &str, slice: &[T]) -> Result<(), AppError> {
    if slice.is_empty() {
        return Err(AppError::client(format!(
            "Validation failed: '{field}' must not be empty"
        )));
    }
    Ok(())
}
