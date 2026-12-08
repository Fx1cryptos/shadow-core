// Unset or unfamiliar deployment modes must use the strict startup path.
export const strictRuntime=!['development','test'].includes(process.env.NODE_ENV??'');
